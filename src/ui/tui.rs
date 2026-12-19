//! Interactive terminal UI: tabs, scrolling cards, masking and JSON snapshots.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Margin};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs};
use ratatui::{DefaultTerminal, Frame};

use crate::changes::{self, Baseline};
use crate::overview;
use crate::report::{Report, Section, Tab};
use crate::ui::view::{self, Opts, theme::*};

const TOAST_TIME: Duration = Duration::from_secs(3);

struct Toast {
    text: String,
    color: Color,
    since: Instant,
}

struct App<'a> {
    collect: &'a dyn Fn() -> Report,
    report: Report,
    baseline: Option<Baseline>,
    /// Derived from `report`/`baseline`/`mask`; rebuilt by `update`, not per frame.
    overview: Vec<Section>,
    changes: Vec<Section>,
    tab: usize,
    scroll: usize,
    max_scroll: usize,
    page: usize,
    mask: bool,
    toast: Option<Toast>,
}

/// `baseline`: snapshot to compare against from the start (opens the Changes tab).
pub fn run(collect: &dyn Fn() -> Report, baseline: Option<Baseline>) -> std::io::Result<()> {
    let tab = if baseline.is_some() { Tab::ALL.len() - 1 } else { 0 };
    let mut app = App {
        collect,
        report: collect(),
        baseline,
        overview: Vec::new(),
        changes: Vec::new(),
        tab,
        scroll: 0,
        max_scroll: 0,
        page: 10,
        mask: false,
        toast: None,
    };
    app.update();
    let mut terminal = ratatui::init();
    let result = app.run(&mut terminal);
    ratatui::restore();
    result
}

impl App<'_> {
    fn run(&mut self, terminal: &mut DefaultTerminal) -> std::io::Result<()> {
        loop {
            if self.toast.as_ref().is_some_and(|t| t.since.elapsed() > TOAST_TIME) {
                self.toast = None;
            }
            terminal.draw(|f| self.draw(f))?;
            // Only wake up on a timer while a toast needs to expire; keys and
            // resizes arrive as events.
            let timeout = match &self.toast {
                Some(t) => TOAST_TIME.saturating_sub(t.since.elapsed()) + Duration::from_millis(50),
                None => Duration::from_secs(3600),
            };
            if !event::poll(timeout)? {
                continue;
            }
            let Event::Key(key) = event::read()? else { continue };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            let tabs = Tab::ALL.len();
            let code = shortcut(key.code);
            if key.modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
                return Ok(());
            }
            match code {
                KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                KeyCode::Right | KeyCode::Tab | KeyCode::Char('l') => self.set_tab((self.tab + 1) % tabs),
                KeyCode::Left | KeyCode::BackTab | KeyCode::Char('h') => self.set_tab((self.tab + tabs - 1) % tabs),
                KeyCode::Char(c @ '1'..='9') => {
                    let i = c as usize - '1' as usize;
                    if i < tabs {
                        self.set_tab(i);
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => self.scroll_by(1),
                KeyCode::Up | KeyCode::Char('k') => self.scroll_by(-1),
                KeyCode::PageDown | KeyCode::Char(' ') => self.scroll_by(self.page as isize),
                KeyCode::PageUp => self.scroll_by(-(self.page as isize)),
                KeyCode::Home | KeyCode::Char('g') => self.scroll = 0,
                KeyCode::End | KeyCode::Char('G') => self.scroll = self.max_scroll,
                KeyCode::Char('m') => {
                    self.mask = !self.mask;
                    self.update();
                    self.notify(if self.mask { "Identifiers masked" } else { "Identifiers visible" });
                }
                KeyCode::Char('r') => {
                    self.notify("Refreshing…");
                    terminal.draw(|f| self.draw(f))?;
                    self.report = (self.collect)();
                    self.update();
                    self.notify("Refreshed");
                }
                KeyCode::Char('s') => self.save(),
                KeyCode::Char('c') => {
                    let picked = pick_file();
                    // Keys pressed while the dialog was open would act on the app now.
                    while event::poll(Duration::ZERO)? {
                        event::read()?;
                    }
                    match picked.and_then(|p| p.map(|p| changes::load(&p)).transpose()) {
                        Ok(Some(b)) => {
                            self.baseline = Some(b);
                            self.update();
                            self.set_tab(Tab::ALL.len() - 1);
                            self.notify("Snapshot loaded");
                        }
                        Ok(None) => {} // cancelled
                        Err(e) => self.notify_error(e),
                    }
                }
                _ => {}
            }
        }
    }

    fn update(&mut self) {
        self.overview = overview::sections(&self.report);
        self.changes = changes::sections(self.baseline.as_ref(), &self.report, self.mask);
    }

    fn set_tab(&mut self, i: usize) {
        self.tab = i;
        self.scroll = 0;
    }

    fn scroll_by(&mut self, d: isize) {
        self.scroll = self.scroll.saturating_add_signed(d).min(self.max_scroll);
    }

    fn notify(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast { text: msg.into(), color: GOOD, since: Instant::now() });
    }

    fn notify_error(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast { text: msg.into(), color: BAD, since: Instant::now() });
    }

    fn save(&mut self) {
        let name = format!("hwid-{}.json", crate::util::timestamp_compact());
        let (digest, _) = overview::digest(&self.report);
        match std::fs::write(&name, self.report.to_json(&digest)) {
            Ok(()) => self.notify(format!("Saved {name}")),
            Err(e) => self.notify_error(format!("Save failed: {e}")),
        }
    }

    fn draw(&mut self, f: &mut Frame) {
        let [header, tabs, body, footer] =
            Layout::vertical([Constraint::Length(1), Constraint::Length(2), Constraint::Min(0), Constraint::Length(1)])
                .areas(f.area());

        // Header: brand + host on the left, badges on the right.
        let mut spans = view::header_spans(&self.report);
        if self.mask {
            spans.push(Span::raw(" "));
            spans.push(Span::styled(" MASKED ", Style::new().fg(Color::Black).bg(IDENT).bold()));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), header);

        let titles = Tab::ALL.iter().enumerate().map(|(i, t)| {
            Line::from(vec![Span::styled(format!("{} ", i + 1), Style::new().fg(FAINT)), Span::raw(t.title())])
        });
        // With padding, the tabs need 111 columns.
        let pad = if tabs.width < 111 { "" } else { " " };
        f.render_widget(
            Tabs::new(titles)
                .select(self.tab)
                .style(Style::new().fg(MUTED))
                .highlight_style(Style::new().fg(ACCENT).add_modifier(Modifier::BOLD | Modifier::UNDERLINED))
                .divider(Span::styled("│", Style::new().fg(FAINT)))
                .padding(pad, pad)
                .block(Block::new().borders(Borders::BOTTOM).border_style(Style::new().fg(FAINT))),
            tabs,
        );

        // Body: cards for the current tab, scrollable.
        let content = body.inner(Margin { horizontal: 1, vertical: 0 });
        let width = content.width.saturating_sub(2) as usize;
        let opts = Opts { mask: self.mask };
        let tab = Tab::ALL[self.tab];
        let mut lines = vec![Line::default()];
        lines.extend(match tab {
            Tab::Overview => view::cards(&self.overview, width, &opts),
            Tab::Changes => view::cards(&self.changes, width, &opts),
            _ => view::cards(self.report.in_tab(tab), width, &opts),
        });
        self.page = (body.height as usize).saturating_sub(2).max(1);
        self.max_scroll = lines.len().saturating_sub(body.height as usize);
        self.scroll = self.scroll.min(self.max_scroll);
        f.render_widget(Paragraph::new(lines).scroll((self.scroll as u16, 0)), content);
        if self.max_scroll > 0 {
            let mut state = ScrollbarState::new(self.max_scroll).position(self.scroll);
            f.render_stateful_widget(
                Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_symbol(None)
                    .end_symbol(None)
                    .track_symbol(Some("│"))
                    .track_style(Style::new().fg(FAINT))
                    .thumb_style(Style::new().fg(MUTED)),
                body,
                &mut state,
            );
        }

        // Footer: key hints + transient message.
        let key = |k: &'static str, d: &'static str| {
            [Span::styled(k, Style::new().fg(ACCENT).bold()), Span::styled(format!(" {d}   "), Style::new().fg(MUTED))]
        };
        let mut hints: Vec<Span> = vec![Span::raw(" ")];
        for (k, d) in [("←→", "tabs"), ("↑↓", "scroll"), ("r", "refresh"), ("m", "mask"), ("s", "save"), ("c", "compare")] {
            hints.extend(key(k, d));
        }
        hints.extend(key("q", "quit"));
        f.render_widget(Paragraph::new(Line::from(hints)), footer);
        if let Some(t) = &self.toast {
            f.render_widget(
                Paragraph::new(Span::styled(format!(" {} ", t.text), Style::new().fg(t.color).italic())).right_aligned(),
                footer,
            );
        }
    }
}

/// Makes letter shortcuts independent of Caps Lock and the keyboard layout: on
/// a Russian layout the C key arrives as a Cyrillic letter, so it's mapped back
/// to the Latin letter on the same key. `G` keeps its own meaning.
fn shortcut(code: KeyCode) -> KeyCode {
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardLayoutList, HKL, VkKeyScanExW};

    let KeyCode::Char(c) = code else { return code };
    let mut latin = c;
    if !c.is_ascii()
        && let Ok(unit) = u16::try_from(c as u32)
    {
        let mut layouts = [HKL::default(); 32];
        let n = unsafe { GetKeyboardLayoutList(Some(&mut layouts)) }.max(0) as usize;
        // The low byte is the virtual key, which for letter keys is 'A'..='Z'.
        // -1 means the layout can't type this character.
        let key = layouts
            .iter()
            .take(n)
            .map(|l| unsafe { VkKeyScanExW(unit, *l) })
            .filter(|r| *r != -1)
            .map(|r| r as u8)
            .find(u8::is_ascii_uppercase);
        if let Some(k) = key {
            latin = if c.is_uppercase() { k as char } else { k.to_ascii_lowercase() as char };
        }
    }
    KeyCode::Char(if latin == 'G' { latin } else { latin.to_ascii_lowercase() })
}

/// Lets the user pick a snapshot with the standard Windows open dialog.
/// `Ok(None)` means cancelled.
fn pick_file() -> Result<Option<PathBuf>, String> {
    use windows::Win32::System::Console::GetConsoleWindow;
    use windows::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GA_ROOTOWNER, GetAncestor};
    use windows::core::{PCWSTR, PWSTR, w};

    let filter: Vec<u16> = "Snapshots (*.json)\0*.json\0All files\0*.*\0\0".encode_utf16().collect();
    // Start where `s` saves snapshots.
    let dir = crate::util::wide(&std::env::current_dir().unwrap_or_default().to_string_lossy());
    let mut file = [0u16; 1024];
    let mut ofn = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        // In Windows Terminal the console window is a hidden stand-in owned by
        // the real one; owning the dialog by it could open it out of sight.
        hwndOwner: unsafe { GetAncestor(GetConsoleWindow(), GA_ROOTOWNER) },
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file.as_mut_ptr()),
        nMaxFile: file.len() as u32,
        lpstrInitialDir: PCWSTR(dir.as_ptr()),
        lpstrTitle: w!("Choose a snapshot to compare with"),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&mut ofn) }.as_bool() {
        return Ok(Some(PathBuf::from(crate::util::from_wide(&file))));
    }
    match unsafe { CommDlgExtendedError() }.0 {
        0 => Ok(None),
        e => Err(format!("can't open the file dialog (error 0x{e:04X})")),
    }
}
