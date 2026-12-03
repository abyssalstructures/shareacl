function ConvertTo-ShareAclPath {
    param([string]$Path)

    $Path = $Path.Trim().Replace('/', '\')
    if (-not [IO.Path]::IsPathFullyQualified($Path) -or $Path -match '^\\\\[?.]\\') {
        throw "Use an absolute local or UNC path: $Path"
    }
    foreach ($segment in ($Path -split '\\')) {
        if ($segment -notin '.', '..' -and ($segment.EndsWith('.') -or $segment.EndsWith(' '))) {
            throw "Path components must not end in a dot or space: $Path"
        }
    }
    [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Path))
}

function Test-ShareAclPathInScope {
    param([string]$Path, [string]$Scope)

    $Path.Equals($Scope, [StringComparison]::OrdinalIgnoreCase) -or
        $Path.StartsWith($Scope.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Test-ShareAclReparsePath {
    param([string]$Path)

    # A scan candidate can be below a junction even when its own attributes look ordinary.
    for ($item = $Path; $null -ne ($parent = [IO.Path]::GetDirectoryName($item)); $item = $parent) {
        if ([IO.File]::GetAttributes($item) -band [IO.FileAttributes]::ReparsePoint) { return $true }
    }
    $false
}

function Get-ShareAclExplicitRuleIndexes {
    param([System.Security.AccessControl.RawAcl]$Dacl, [string]$Sid)

    for ($index = 0; $index -lt $Dacl.Count; $index++) {
        $rule = $Dacl[$index]
        if ($rule -is [System.Security.AccessControl.KnownAce] -and
            $rule.SecurityIdentifier.Value -eq $Sid -and
            -not ($rule.AceFlags -band [System.Security.AccessControl.AceFlags]::Inherited)) {
            $index
        }
    }
}

function Get-ShareAclExplicitRules {
    param([System.Security.AccessControl.RawAcl]$Dacl, [string]$Sid)

    foreach ($index in Get-ShareAclExplicitRuleIndexes $Dacl $Sid) { $Dacl[$index] }
}

function Test-ShareAclRemovalLeavesAccess {
    param([System.Security.AccessControl.RawAcl]$Dacl, [string]$Sid)

    # Only another principal's Allow ACE that applies to this object counts. The
    # source's own inherited ACEs do not: an orphaned SID grants nobody access, and
    # removing the source from an ancestor later strips them. Callback and empty
    # ACEs may grant nothing, so they do not count either.
    foreach ($ace in $Dacl) {
        if ($ace -is [System.Security.AccessControl.QualifiedAce] -and
            $ace.SecurityIdentifier.Value -ne $Sid -and
            $ace.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessAllowed -and
            -not $ace.IsCallback -and $ace.AccessMask -ne 0 -and
            -not ($ace.AceFlags -band [System.Security.AccessControl.AceFlags]::InheritOnly)) {
            return $true
        }
    }
    $false
}

function Get-ShareAclRuleSignature {
    param([object[]]$Rules)

    [string[]]$entries = @(foreach ($rule in $Rules) {
        $bytes = [byte[]]::new($rule.BinaryLength)
        $rule.GetBinaryForm($bytes, 0)
        [Convert]::ToBase64String($bytes)
    })
    [Array]::Sort($entries, [StringComparer]::Ordinal)
    $entries -join ','
}

function Get-ShareAclDescriptor {
    param($Acl)

    [System.Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
}

function Set-ShareAclDacl {
    param([string]$Path, [System.Security.AccessControl.FileSystemSecurity]$Security)

    # These overloads persist only modified sections. Set-Acl can write every section.
    if ($Security -is [System.Security.AccessControl.DirectorySecurity]) {
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($Path), $Security)
    } else {
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($Path), $Security)
    }
}

function Get-ShareAclApprovedState {
    param([string]$Path, [string]$SourceSid, [string]$ApprovedRules)

    if (Test-ShareAclReparsePath $Path) {
        return @{ Refusal = @{ Code = 'skip'; Detail = 'Reparse point in the path. No change made.' } }
    }

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $descriptor = Get-ShareAclDescriptor $acl
    $source = @(Get-ShareAclExplicitRules $descriptor.DiscretionaryAcl $SourceSid)
    if ((Get-ShareAclRuleSignature $source) -cne $ApprovedRules) {
        return @{ Refusal = @{ Code = 'noop'; Detail = 'Source rules changed since preview. Preview again.' } }
    }
    @{ Refusal = $null; Acl = $acl; Descriptor = $descriptor; Source = $source }
}

function ConvertTo-ShareAclWriteSecurity {
    param($Acl, [System.Security.AccessControl.RawSecurityDescriptor]$Descriptor)

    # Stage only the Access section so the write cannot rewrite the owner, group, or SACL.
    $bytes = [byte[]]::new($Descriptor.BinaryLength)
    $Descriptor.GetBinaryForm($bytes, 0)
    $security = if ($Acl -is [System.Security.AccessControl.DirectorySecurity]) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $security.SetSecurityDescriptorBinaryForm($bytes, [System.Security.AccessControl.AccessControlSections]::Access)
    $security
}

function Invoke-ShareAclReplacement {
    param([string]$Path, [string]$SourceSid, [string]$TargetSid, [string]$ApprovedRules)

    $live = Get-ShareAclApprovedState $Path $SourceSid $ApprovedRules
    if ($live.Refusal) { return $live.Refusal }

    $replacement = [System.Security.Principal.SecurityIdentifier]::new($TargetSid)
    foreach ($rule in $live.Source) { $rule.SecurityIdentifier = $replacement }

    $writeSecurity = ConvertTo-ShareAclWriteSecurity $live.Acl $live.Descriptor
    $staged = Get-ShareAclDescriptor $writeSecurity
    $expected = Get-ShareAclRuleSignature @(Get-ShareAclExplicitRules $staged.DiscretionaryAcl $TargetSid)

    Set-ShareAclDacl $Path $writeSecurity
    @{ Code = 'ok'; Detail = "Replaced $($live.Source.Count) explicit rule(s)."; Expected = $expected }
}

function Invoke-ShareAclRemoval {
    param([string]$Path, [string]$SourceSid, [string]$ApprovedRules)

    $live = Get-ShareAclApprovedState $Path $SourceSid $ApprovedRules
    if ($live.Refusal) { return $live.Refusal }
    # An empty approval matches a path with no source rules. Writing it would only
    # re-propagate an unchanged DACL through the subtree.
    if ($live.Source.Count -eq 0) {
        return @{ Code = 'noop'; Detail = 'No explicit source rules found. No change made.' }
    }

    $dacl = $live.Descriptor.DiscretionaryAcl
    if (-not (Test-ShareAclRemovalLeavesAccess $dacl $SourceSid)) {
        return @{ Code = 'skip'; Detail = 'Removing these rules would leave no Allow rules on this path. No change made.' }
    }

    # Removing from the end keeps the indexes still to be removed valid.
    $indexes = @(Get-ShareAclExplicitRuleIndexes $dacl $SourceSid)
    for ($position = $indexes.Count - 1; $position -ge 0; $position--) { $dacl.RemoveAce($indexes[$position]) }

    $writeSecurity = ConvertTo-ShareAclWriteSecurity $live.Acl $live.Descriptor
    Set-ShareAclDacl $Path $writeSecurity
    @{ Code = 'ok'; Detail = "Removed $($live.Source.Count) explicit rule(s)."; Expected = '' }
}
