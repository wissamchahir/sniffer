use crate::engine::Engine;
use gpui::{AppContext as _, TestAppContext, px, size};
use sniffer_engine::testing::{TestCapture, TestEngine};

pub(crate) fn engine(capture: TestCapture) -> Engine {
    Engine::running(
        TestEngine::default()
            .capturing(capture)
            .build()
            .expect("the engine starts"),
    )
}

#[gpui::test]
fn the_window_opens_at_1440_by_900(app: &mut TestAppContext) {
    app.update(|opened| crate::open(opened, engine(TestCapture::opened())))
        .expect("the window opens");
    let windows = app.windows();
    assert_eq!(windows.len(), 1, "one window opens");
    let viewport = app
        .update_window(windows[0], |_, window, _| window.viewport_size())
        .expect("the window is there");
    assert_eq!(viewport, size(px(1440.0), px(900.0)));
}
