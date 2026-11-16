use crate::command::CommandText;
pub(crate) const COMPLETION_COMMAND: CommandText = CommandText {
    usage: "sniffer completion powershell",
    summary: "Prints a PowerShell script that completes sniffer's commands, options and known values",
    options: &[],
    examples: &[
        "sniffer completion powershell",
        "sniffer completion powershell | Out-String | Invoke-Expression",
    ],
};
pub(crate) const COMPLETION_ARGUMENTS: &str = "completion takes the shell's name, powershell.";
pub(crate) const COMPLETION_SHELL: &str = "powershell";
pub(crate) const COMPLETER_HEAD: &str =
    "Register-ArgumentCompleter -Native -CommandName 'sniffer', 'sniffer.exe' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = [ordered]@{
";
pub(crate) const COMPLETER_TAIL: &str = "    }
    $typed = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.ToString() })
    if ($wordToComplete -ne '') { $typed = @($typed | Select-Object -SkipLast 1) }
    if ($typed.Count -eq 0) {
        $candidates = @($commands.Keys)
        $kind = 'Command'
    } elseif (-not $commands.Contains($typed[0])) {
        return
    } else {
        $options = $commands[$typed[0]]
        $previous = $typed[-1]
        if ($options.Contains($previous) -and $null -ne $options[$previous]) {
            $candidates = @($options[$previous])
            $kind = 'ParameterValue'
        } else {
            $candidates = @($options.Keys)
            $kind = 'ParameterName'
        }
    }
    $candidates | Where-Object { $_.StartsWith($wordToComplete, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, $kind, $_)
    }
}
";
pub(crate) const NO_VALUE: &str = "$null";
