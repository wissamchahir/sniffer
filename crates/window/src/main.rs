#![cfg_attr(windows, windows_subsystem = "windows")]
#![expect(
    clippy::multiple_crate_versions,
    reason = "gpui-pre and its own dependencies ask for several versions of the same crates"
)]

mod activity;
mod assets;
mod attention;
mod bar;
mod charts;
mod choices;
mod clearing;
mod columns;
mod details;
mod empty;
mod engine;
mod filters;
mod first_run;
mod fit;
mod flags;
mod held;
mod hover;
mod keymap;
mod lists;
mod menu;
mod notices;
mod number;
mod pages;
mod palette;
mod panel;
mod parts;
mod peers;
mod picker;
mod resume;
mod saved;
mod search;
mod selection;
mod settings;
mod shell;
mod sidebar;
mod sparkline;
mod table;
#[cfg(test)]
mod tests;
mod tokens;
mod trail;
mod transfer;
mod wording;

use assets::Assets;
use choices::{Choice as _, Reopen};
use engine::{Engine, Launch};
use gpui::{
    App, AppContext as _, Bounds, Result, TitlebarOptions, WindowBounds, WindowHandle,
    WindowOptions, point, px, size,
};
use gpui_component::{Root, TitleBar};
use resume::Placement;
use shell::Shell;
use sniffer_engine::sniffer::Sniffer;
#[cfg(any(not(windows), test))]
use sniffer_engine::toast;
use std::collections::BTreeMap;
use std::env;

fn open(app: &mut App, engine: Engine) -> Result<WindowHandle<Root>> {
    gpui_component::init(app);
    #[cfg(any(not(windows), test))]
    app.set_app_identity(toast::APP_ID, toast::APP_NAME);
    keymap::bind(app, keymap::Keymap::default());
    keymap::follow_layout(app);
    app.text_system().add_fonts(tokens::fonts())?;
    let saved = engine
        .sniffer()
        .map_or_else(BTreeMap::new, Sniffer::window_choices);
    let placement = (Reopen::read(&saved) == Reopen::InPlace)
        .then(|| Placement::read(&saved))
        .flatten();
    let (display_id, window_bounds) = placement.map_or_else(
        || {
            let bounds = Bounds::centered(None, size(px(1440.0), px(900.0)), app);
            (None, WindowBounds::Windowed(bounds))
        },
        |kept| kept.opened(app),
    );
    let options = WindowOptions {
        titlebar: Some(TitlebarOptions {
            title: Some(wording::NAME.into()),
            traffic_light_position: Some(point(px(14.0), px(15.0))),
            ..TitleBar::title_bar_options()
        }),
        window_bounds: Some(window_bounds),
        display_id,
        window_min_size: Some(size(
            px(tokens::SMALLEST_WINDOW_WIDTH),
            px(tokens::SMALLEST_WINDOW_HEIGHT),
        )),
        ..TitleBar::window_options()
    };
    let handle = app.open_window(options, |window, application| {
        let shell = application.new(|context| Shell::new(engine, window, context));
        application.new(|context| Root::new(shell, window, context))
    })?;
    app.activate(true);
    Ok(handle)
}

fn main() {
    gpui_platform::application()
        .with_assets(Assets)
        .run(|app: &mut App| {
            app.on_window_closed(|application, _| {
                if application.windows().is_empty() {
                    application.quit();
                }
            })
            .detach();
            let engine = Engine::start(Launch::read(env::args_os().skip(1)));
            if open(app, engine).is_err() {
                app.quit();
            }
        });
}
