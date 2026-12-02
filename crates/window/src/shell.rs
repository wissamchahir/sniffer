use gpui::{Context, IntoElement, Render, Window, div, prelude::*};
use gpui_component::TitleBar;

pub(crate) struct Shell;

impl Render for Shell {
    fn render(&mut self, _: &mut Window, _: &mut Context<'_, Self>) -> impl IntoElement {
        div().flex().flex_col().size_full().child(TitleBar::new())
    }
}
