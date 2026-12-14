@{
    # gowild is a console reporting tool: Write-Host is its deliberate output
    # mechanism (colors on screen, plain text in the log), and empty catch
    # blocks are intentional best-effort probes for hardware that may not
    # expose a given counter.
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',
        'PSAvoidUsingEmptyCatchBlock'
    )
}
