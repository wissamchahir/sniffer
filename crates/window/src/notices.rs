#[cfg(test)]
mod tests;

use crate::choices::Addresses;
use crate::engine::News;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{App, Window, div, prelude::*, px};
use gpui_component::WindowExt as _;
use gpui_component::notification::Notification;
use sniffer_engine::alerts::grouped;
#[cfg(all(windows, not(test)))]
use sniffer_engine::toast::show;
use sniffer_engine::toast::{Notice, Refusal};

struct Refused;

pub(crate) fn raise(
    news: &News,
    addresses: Addresses,
    tokens: Tokens,
    system: impl Fn(&Notice, &App) -> Result<(), Refusal>,
    window: &mut Window,
    app: &mut App,
) {
    let is_away = !window.is_window_active();
    let mut refusals: Vec<String> = Vec::new();
    for (kind, group) in grouped(&news.alerts) {
        let notice = wording::notice(kind, &group, addresses);
        if is_away && let Err(refusal) = system(&notice, app) {
            let sentence = wording::notice_refused(&refusal);
            if !refusals.contains(&sentence) {
                refusals.push(sentence);
            }
        }
        window.push_notification(card(notice, tokens), app);
    }
    for warning in &news.arp_warnings {
        let notice = wording::arp_warning(warning, addresses);
        window.push_notification(card(notice, tokens).autohide(false), app);
    }
    for sentence in refusals {
        let notice = Notice {
            title: sentence.clone(),
            body: String::new(),
        };
        window.push_notification(
            card(notice, tokens)
                .id1::<Refused>(sentence)
                .autohide(false),
            app,
        );
    }
}

pub(crate) fn say(sentence: &str, tokens: Tokens, window: &mut Window, app: &mut App) {
    let notice = Notice {
        title: sentence.to_owned(),
        body: String::new(),
    };
    window.push_notification(card(notice, tokens), app);
}

fn card(notice: Notice, tokens: Tokens) -> Notification {
    Notification::new()
        .bg(tokens.background)
        .border_color(tokens.rule)
        .content(move |_, _, _| {
            let title = notice.title.clone();
            let body = notice.body.clone();
            let title_selector = title.clone();
            let body_selector = body.clone();
            div()
                .flex()
                .flex_col()
                .gap(px(tokens::FACT_INSET))
                .text_size(px(tokens::TEXT_SIZE))
                .line_height(px(tokens::LINE_HEIGHT))
                .child(
                    div()
                        .debug_selector(|| title_selector)
                        .text_color(tokens.text)
                        .child(title),
                )
                .children((!body.is_empty()).then(|| {
                    div()
                        .debug_selector(|| body_selector)
                        .text_color(tokens.muted)
                        .child(body)
                }))
                .into_any_element()
        })
}

#[cfg(all(windows, not(test)))]
pub(crate) fn system(notice: &Notice, _: &App) -> Result<(), Refusal> {
    show(notice)
}

#[cfg(any(not(windows), test))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "only the engine's toast code reports a refusal"
)]
pub(crate) fn system(notice: &Notice, app: &App) -> Result<(), Refusal> {
    app.show_system_notification(gpui::SystemNotification {
        tag: format!("{}\n{}", notice.title, notice.body).into(),
        title: notice.title.clone().into(),
        body: notice.body.clone().into(),
        actions: Vec::new(),
    });
    Ok(())
}
