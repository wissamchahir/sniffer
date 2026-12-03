#![expect(
    clippy::derive_partial_eq_without_eq,
    reason = "gpui's actions macro derives only partial equality for each action"
)]

gpui::actions!(
    sniffer,
    [
        ShowPalette,
        ShowSettings,
        FindPeer,
        FilterPeers,
        ToggleCapture,
        PauseCapture,
        CopyAddress,
        ImportNotebook,
        ExportNotebook,
        ToggleSidebar,
        ExportTableCsv,
        ExportTableJson,
        Quit
    ]
);
