use super::Shell;
use crate::tokens::Appearance;
use gpui::{Entity, TestAppContext, VisualTestContext};
use gpui_component::{Root, Theme, ThemeMode};

fn open(app: &mut TestAppContext) -> (Entity<Shell>, &mut VisualTestContext) {
    let root = app.update(crate::open).expect("the window opens");
    let shell = root
        .update(app, |opened: &mut Root, _, _| {
            opened.view().clone().downcast::<Shell>()
        })
        .expect("the window is there")
        .expect("the window shows the shell");
    let window = VisualTestContext::from_window(root.into(), app).into_mut();
    window.run_until_parked();
    (shell, window)
}

fn mode(window: &mut VisualTestContext) -> ThemeMode {
    window.update(|_, app| Theme::global(app).mode)
}

#[gpui::test]
fn the_theme_follows_the_system_from_light_to_dark_and_back(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    assert_eq!(mode(window), ThemeMode::Light);
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Dark, view_context);
    });
    assert_eq!(mode(window), ThemeMode::Dark);
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Light, view_context);
    });
    assert_eq!(mode(window), ThemeMode::Light);
}

#[gpui::test]
fn the_window_writes_in_inter_and_jetbrains_mono(app: &mut TestAppContext) {
    let (_, window) = open(app);
    let families = window.update(|_, opened| {
        let theme = Theme::global(opened);
        (
            theme.font_family.to_string(),
            theme.mono_font_family.to_string(),
        )
    });
    assert_eq!(families, ("Inter".to_owned(), "JetBrains Mono".to_owned()));
}
