use gpui::{AppContext as _, TestAppContext, px, size};

#[gpui::test]
fn the_window_opens_at_1440_by_900(context: &mut TestAppContext) {
    context.update(crate::open).expect("the window opens");
    let windows = context.windows();
    assert_eq!(windows.len(), 1, "one window opens");
    let viewport = context
        .update_window(windows[0], |_, window, _| window.viewport_size())
        .expect("the window is there");
    assert_eq!(viewport, size(px(1440.0), px(900.0)));
}
