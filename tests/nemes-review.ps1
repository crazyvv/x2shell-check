# Compare only allow-listed data from an older scan and ensure KB merging matches the plan.
& {
    $raw='{"Host":"WEB01","Build":14393,"Net35":true,"Net4Installed":true,"Decision":{"Framework":{"CVE":"CVE-2026-142748","ApplicableKBs":"KB5134786,KB5137295","PatchState":"PATCHED"},"IIS":{"CVE":"CVE-2026-105519","ApplicableKBs":"KB5143581","PatchState":"PATCHED"},"Plan":{"KBs":"KB5137295, KB5143581","UnverifiedKBs":"KB5143581","MissingKBs":"KB5137295"}},"StartUtc":""}'
    $current=ConvertFrom-Json $raw
    $current.StartUtc='2026-12-13T00:00:00Z'
    $old=ConvertFrom-Json $raw
    $old.StartUtc='2026-12-12T00:00:00Z'
    $old.Decision.Framework.PatchState='UNKNOWN'
    $plan=@(Get-NemesRemediation $current)
    Assert-Result $plan.Count 2 'duplicate packages merged'
    Assert-Result $plan[1].Components '.NET 3.5 + Windows IIS' 'combined KB scope'
    Assert-Result $plan[0].Components '.NET 4.x' 'separate 4.x'
    Assert-Result $plan[1].State 'REVIEW' 'unknown is not missing'
    $diff=Compare-NemesResult $current $old
    $fields=@($diff.Rows | Where-Object Changed)
    Assert-Result $fields.Count 1 'one change'
    Assert-Result $fields[0].After 'PATCHED' 'current assessment stays authoritative'
    $old.Decision.IIS.PatchState='<script>'
    Assert-Result ((Compare-NemesResult $current $old | ConvertTo-Json -Depth 5) -match 'script>') $false 'ignore untrusted output strings'
    foreach ($reason in 'newer','different host','invalid schema') {
        $old.StartUtc='2026-12-12T00:00:00Z'
        $old.Host='WEB01'
        if ($reason -eq 'newer') { $old.StartUtc=$current.StartUtc }
        if ($reason -eq 'different host') { $old.Host='WEB02' }
        if ($reason -eq 'invalid schema') { $old.Decision.IIS.CVE='wrong' }
        $ok=$false
        try { $null=Compare-NemesResult $current $old } catch { $ok=$true }
        Assert-Result $ok $true "reject prior report $reason"
    }
    $h=[Text.StringBuilder]::new()
    Add-NemesReviewHtml $h @{Comparison=$diff; Remediation=$plan; CheckMode='QUICK'; HostProfile=@{ReasonZh='<bad>'; ReasonEn='x&y'}}
    Assert-Result ($h.ToString() -match 'Quick mode omits intrusion checks' -and $h.ToString() -match 'Before and after' -and !$h.ToString().Contains('<bad>')) $true 'review HTML escaping and coverage'
}
