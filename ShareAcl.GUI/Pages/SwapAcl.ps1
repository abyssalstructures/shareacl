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

function Get-ShareAclDirectoryEntries {
    param([string]$Directory)

    # Hidden and system entries count. A folder that cannot be listed gives none.
    [IO.Directory]::GetFileSystemEntries($Directory, '*',
        [IO.EnumerationOptions]@{ AttributesToSkip = [IO.FileAttributes]::None; IgnoreInaccessible = $true })
}

function Get-ShareAclAmbiguousScopeRefusal {
    param([string]$Scope)

    # Test-ShareAclPathInScope ignores case, so where a case-sensitive directory holds
    # both Team and team, a path below team passes for one below Team. Returns a
    # refusal when a folder on the way to Scope holds more than one name that the
    # same comparison cannot tell from the next component. Every entry is compared,
    # because Windows filters a listing by name with the directory's own case rules.
    $root = [IO.Path]::GetPathRoot($Scope)
    $parent = $root
    foreach ($name in $Scope.Substring($root.Length).Split('\', [StringSplitOptions]::RemoveEmptyEntries)) {
        [string[]]$entries = @(Get-ShareAclDirectoryEntries $parent)
        # Entries share the parent's prefix, so their paths collide only when names do,
        # and a listing without a collision needs no look at each name.
        if ([System.Collections.Generic.HashSet[string]]::new($entries, [StringComparer]::OrdinalIgnoreCase).Count -lt $entries.Count -and
            @($entries | Where-Object { [IO.Path]::GetFileName($_).Equals($name, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 1) {
            return "The scope is ambiguous: $parent contains names that differ only by case, so ACL Swap cannot limit changes to $Scope safely. Rename them so they differ by more than case, or choose another scope."
        }
        $parent = [IO.Path]::Combine($parent, $name)
    }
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

function Test-ShareAclGrantingAce {
    param($Ace, [string]$Sid)

    # Only another principal's Allow ACE counts. The source's own inherited ACEs do
    # not: an orphaned SID grants nobody access, and removing the source from an
    # ancestor later strips them. Callback and empty ACEs may grant nothing. CREATOR
    # OWNER and CREATOR GROUP match no token: NTFS maps them only when a child
    # inherits them, and it makes an explicit one inherit-only or drops it.
    $Ace -is [System.Security.AccessControl.QualifiedAce] -and
        $Ace.SecurityIdentifier.Value -notin $Sid, 'S-1-3-0', 'S-1-3-1' -and
        $Ace.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessAllowed -and
        -not $Ace.IsCallback -and $Ace.AccessMask -ne 0
}

function Test-ShareAclRemovalLeavesAccess {
    param([System.Security.AccessControl.RawAcl]$Dacl, [string]$Sid)

    foreach ($ace in $Dacl) {
        if ((Test-ShareAclGrantingAce $ace $Sid) -and
            -not ($ace.AceFlags -band [System.Security.AccessControl.AceFlags]::InheritOnly)) {
            return $true
        }
    }
    $false
}

function Get-ShareAclInheritedAces {
    param(
        [System.Security.AccessControl.RawAcl]$ParentDacl,
        [bool]$IsContainer,
        [System.Security.Principal.SecurityIdentifier]$Owner
    )

    # Rebuilds the ACEs NTFS gives a child of this parent. CREATOR OWNER and generic
    # rights are split into an effective ACE for the owner or the specific rights and
    # an inherit-only copy. CREATOR GROUP is left out so it never counts as access.
    $flagType = [System.Security.AccessControl.AceFlags]
    $propagating = $flagType::ContainerInherit -bor $flagType::ObjectInherit
    foreach ($ace in $ParentDacl) {
        if ($ace -isnot [System.Security.AccessControl.CommonAce] -or $ace.SecurityIdentifier.Value -eq 'S-1-3-1') { continue }
        $noPropagate = [bool]($ace.AceFlags -band $flagType::NoPropagateInherit)
        if ($IsContainer) {
            $applies = [bool]($ace.AceFlags -band $flagType::ContainerInherit)
            $onward = if ($noPropagate) { $flagType::None } else { $ace.AceFlags -band $propagating }
        } else {
            $applies = [bool]($ace.AceFlags -band $flagType::ObjectInherit)
            $onward = $flagType::None
        }

        $creatorOwner = $ace.SecurityIdentifier.Value -eq 'S-1-3-0'
        $mask = $ace.AccessMask
        $generic = $mask -band 0xF0000000
        if ($generic) {
            $mask = $mask -band 0x0FFFFFFF
            if ($generic -band 0x80000000) { $mask = $mask -bor 0x120089 }
            if ($generic -band 0x40000000) { $mask = $mask -bor 0x120116 }
            if ($generic -band 0x20000000) { $mask = $mask -bor 0x1200A0 }
            if ($generic -band 0x10000000) { $mask = $mask -bor 0x1F01FF }
        }
        $opaque = $ace.GetOpaque()
        if ($applies -and $onward -and -not $creatorOwner -and -not $generic) {
            [System.Security.AccessControl.CommonAce]::new($onward -bor $flagType::Inherited, $ace.AceQualifier,
                $ace.AccessMask, $ace.SecurityIdentifier, $ace.IsCallback, $opaque)
            continue
        }
        if ($applies -and -not ($creatorOwner -and $null -eq $Owner)) {
            $sid = if ($creatorOwner) { $Owner } else { $ace.SecurityIdentifier }
            [System.Security.AccessControl.CommonAce]::new($flagType::Inherited, $ace.AceQualifier, $mask, $sid, $ace.IsCallback, $opaque)
        }
        if ($onward) {
            [System.Security.AccessControl.CommonAce]::new($onward -bor $flagType::InheritOnly -bor $flagType::Inherited,
                $ace.AceQualifier, $ace.AccessMask, $ace.SecurityIdentifier, $ace.IsCallback, $opaque)
        }
    }
}

function Get-ShareAclParentDacl {
    param([string]$Path)

    # A root or an unreadable parent passes on no ACEs, so the guard can only skip more.
    $parent = [IO.Path]::GetDirectoryName($Path)
    if (-not $parent) { return $null }
    try {
        $security = [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($parent),
            [System.Security.AccessControl.AccessControlSections]::Access)
        , (Get-ShareAclDescriptor $security).DiscretionaryAcl
    } catch {
        $null
    }
}

function Get-ShareAclAcesAfterRemoval {
    param(
        [string]$Path,
        [System.Security.AccessControl.RawSecurityDescriptor]$Descriptor,
        [string]$SourceSid,
        [bool]$IsContainer
    )

    # Writing an unprotected DACL replaces its inherited ACEs with those of the live
    # parent, so ACEs inherited before a move or a skipped propagation do not survive.
    $protected = [bool]($Descriptor.ControlFlags -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
    $after = [System.Security.AccessControl.RawAcl]::new([System.Security.AccessControl.GenericAcl]::AclRevision, 8)
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        $inherited = [bool]($ace.AceFlags -band [System.Security.AccessControl.AceFlags]::Inherited)
        $explicitSource = $ace -is [System.Security.AccessControl.KnownAce] -and
            $ace.SecurityIdentifier.Value -eq $SourceSid -and -not $inherited
        if (-not $explicitSource -and ($protected -or -not $inherited)) { $after.InsertAce($after.Count, $ace.Copy()) }
    }
    if (-not $protected) {
        $parentDacl = Get-ShareAclParentDacl $Path
        if ($null -ne $parentDacl) {
            foreach ($ace in Get-ShareAclInheritedAces $parentDacl $IsContainer $Descriptor.Owner) { $after.InsertAce($after.Count, $ace) }
        }
    }
    , $after
}

function Get-ShareAclRemovalBlock {
    param(
        [string]$Path,
        [System.Security.AccessControl.RawSecurityDescriptor]$Descriptor,
        [string]$SourceSid,
        [bool]$IsContainer
    )

    # Preview and execute both judge the DACL as the write will leave it. Returns
    # 'object' or 'descendants' when the removal must be skipped, otherwise ''.
    $after = Get-ShareAclAcesAfterRemoval $Path $Descriptor $SourceSid $IsContainer
    if (-not (Test-ShareAclRemovalLeavesAccess $after $SourceSid)) { return 'object' }
    if (-not $IsContainer) { return '' }

    # Descendants that inherit only from a removed rule would be left with no Allow
    # ACE. Each kind of inheritance the rule passed on needs another principal's
    # Allow that passes it on at least as deep.
    $flagType = [System.Security.AccessControl.AceFlags]
    foreach ($rule in Get-ShareAclExplicitRules $Descriptor.DiscretionaryAcl $SourceSid) {
        if ($rule.AceQualifier -ne [System.Security.AccessControl.AceQualifier]::AccessAllowed) { continue }
        $deep = -not ($rule.AceFlags -band $flagType::NoPropagateInherit)
        foreach ($kind in $flagType::ContainerInherit, $flagType::ObjectInherit) {
            if (-not ($rule.AceFlags -band $kind)) { continue }
            $covered = $false
            foreach ($ace in $after) {
                if ((Test-ShareAclGrantingAce $ace $SourceSid) -and ($ace.AceFlags -band $kind) -and
                    -not ($deep -and ($ace.AceFlags -band $flagType::NoPropagateInherit))) {
                    $covered = $true
                    break
                }
            }
            if (-not $covered) { return 'descendants' }
        }
    }
    ''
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

function ConvertFrom-ShareAclRuleSignature {
    param([string]$Signature)

    foreach ($entry in ($Signature -split ',')) {
        if ($entry) { [System.Security.AccessControl.GenericAce]::CreateFromBinaryForm([Convert]::FromBase64String($entry), 0) }
    }
}

function Get-ShareAclDescriptor {
    param($Acl)

    [System.Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
}

function Get-ShareAclAccessDescriptor {
    param([string]$Path, [bool]$IsContainer)

    $item = if ($IsContainer) { [IO.DirectoryInfo]::new($Path) } else { [IO.FileInfo]::new($Path) }
    Get-ShareAclDescriptor ([IO.FileSystemAclExtensions]::GetAccessControl($item, [System.Security.AccessControl.AccessControlSections]::Access))
}

function Get-ShareAclDaclImage {
    param([System.Security.AccessControl.RawSecurityDescriptor]$Descriptor)

    # What a DACL write replaces: every ACE in order, and whether the DACL is
    # protected. A missing DACL and an empty one give different images.
    $dacl = $Descriptor.DiscretionaryAcl
    $length = if ($null -eq $dacl) { 0 } else { $dacl.BinaryLength }
    $bytes = [byte[]]::new(1 + $length)
    $bytes[0] = [byte][bool]($Descriptor.ControlFlags -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
    if ($null -ne $dacl) { $dacl.GetBinaryForm($bytes, 1) }
    [Convert]::ToBase64String($bytes)
}

function Get-ShareAclConcurrentChangeRefusal {
    param([string]$Path, [bool]$IsContainer, [string]$Snapshot)

    # The write replaces the whole DACL with one derived from Snapshot, so an edit
    # made since then, by anyone and to any ACE, would be erased. Windows offers no
    # compare-and-swap for DACLs: a change that lands between this read and the
    # write can still be lost, but the window shrinks to that gap.
    if ((Get-ShareAclDaclImage (Get-ShareAclAccessDescriptor $Path $IsContainer)) -cne $Snapshot) {
        @{ Code = 'noop'; Detail = 'Permissions changed while the change was being prepared. No change made. Preview again.' }
    }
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
    # Taken now, because the callers edit Descriptor's ACEs in place to stage the write.
    @{ Refusal = $null; Acl = $acl; Descriptor = $descriptor; Source = $source; Snapshot = Get-ShareAclDaclImage $descriptor }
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

function Test-ShareAclStaleSourceAce {
    param(
        [System.Security.AccessControl.RawAcl]$ParentDacl,
        [System.Security.AccessControl.RawSecurityDescriptor]$Descriptor,
        [string]$SourceSid,
        [bool]$IsContainer
    )

    # An inherited source ACE is left over when the live parent no longer passes that
    # access down. NTFS merges the ACEs one SID inherits, and CREATOR OWNER becomes an
    # ACE for an owner that may be the source, so compare the access granted to the
    # object itself and passed on by each kind of inheritance, not the exact ACEs.
    # A callback ACE grants only while its condition holds, so access is compared per
    # condition: unconditional access and access under another condition never stand
    # in for it, nor it for them. Returns $null, not $false, when the object holds
    # inherited ACEs this cannot compare, so a caller cannot take it as clean.
    $flagType = [System.Security.AccessControl.AceFlags]
    $facets = {
        param($Ace)
        $opaque = $Ace.GetOpaque()
        $condition = if ($Ace.IsCallback -and $null -ne $opaque) { [Convert]::ToBase64String($opaque) }
        $kind = "$($Ace.AceQualifier)|$($Ace.IsCallback)|$condition"
        if (-not ($Ace.AceFlags -band $flagType::InheritOnly)) { "$kind|Self" }
        if ($Ace.AceFlags -band $flagType::ContainerInherit) { "$kind|CI" }
        if ($Ace.AceFlags -band $flagType::ObjectInherit) { "$kind|OI" }
    }
    # Ordinal, because Base64 is case-sensitive and @{} is not.
    $passed = [hashtable]::new([StringComparer]::Ordinal)
    foreach ($ace in Get-ShareAclInheritedAces $ParentDacl $IsContainer $Descriptor.Owner) {
        if ($ace.SecurityIdentifier.Value -ne $SourceSid) { continue }
        foreach ($key in & $facets $ace) { $passed[$key] = [int]$passed[$key] -bor $ace.AccessMask }
    }
    $uncompared = $false
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        if (-not ($ace.AceFlags -band $flagType::Inherited)) { continue }
        # Object and compound ACEs are not modelled, and an ACE of an unknown type does
        # not say whose it is. A leftover found beside them still counts.
        if ($ace -isnot [System.Security.AccessControl.CommonAce]) {
            if ($ace -isnot [System.Security.AccessControl.KnownAce] -or $ace.SecurityIdentifier.Value -eq $SourceSid) { $uncompared = $true }
            continue
        }
        if ($ace.SecurityIdentifier.Value -ne $SourceSid) { continue }
        foreach ($key in & $facets $ace) {
            if ($ace.AccessMask -band -bnot [int]$passed[$key]) { return $true }
        }
    }
    if ($uncompared) { return $null }
    $false
}

function Find-ShareAclInheritedSource {
    param(
        [string]$Path,
        [System.Security.AccessControl.RawAcl]$Dacl,
        [string]$SourceSid,
        [bool]$IncludeFiles,
        [scriptblock]$OnProgress
    )

    # Walks the part of the subtree that inherits from Path, whose DACL is Dacl, and
    # counts the top-most descendants still carrying source access their parent no
    # longer passes down. Nothing below a protected DACL inherits from Path. A folder
    # with its own inheritable source ACE still passes on what it inherits, so the
    # walk goes on below it; each entry is judged against its own parent's DACL as
    # read here, which accepts what that folder's own ACE legitimately passes down.
    # An entry whose source ACEs cannot be compared counts as unreadable.
    $flagType = [System.Security.AccessControl.AceFlags]
    $sections = [System.Security.AccessControl.AccessControlSections]'Access, Owner'
    $options = [IO.EnumerationOptions]@{ AttributesToSkip = [IO.FileAttributes]::None; IgnoreInaccessible = $false }
    $root = [IO.DirectoryInfo]::new($Path)
    $pending = [System.Collections.Generic.Queue[object]]::new()
    $pending.Enqueue([pscustomobject]@{ Directory = $root; Dacl = $Dacl })
    # Error is set when Path itself cannot be listed, so nothing below it was checked.
    $walk = [pscustomobject]@{ Found = 0; Example = $null; Unreadable = 0; Checked = 0; Error = $null }
    while ($pending.Count -gt 0) {
        $parent = $pending.Dequeue()
        $directory = $parent.Directory
        try {
            $entries = if ($IncludeFiles) {
                @($directory.EnumerateFileSystemInfos('*', $options))
            } else {
                @($directory.EnumerateDirectories('*', $options))
            }
        } catch {
            if ([object]::ReferenceEquals($directory, $root)) { $walk.Error = $_.Exception.GetBaseException().Message } else { $walk.Unreadable++ }
            continue
        }
        foreach ($entry in $entries) {
            $walk.Checked++
            if ($null -ne $OnProgress -and ($walk.Checked % 250) -eq 0) { & $OnProgress $walk.Checked $Path }
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            try {
                $descriptor = Get-ShareAclDescriptor ([IO.FileSystemAclExtensions]::GetAccessControl($entry, $sections))
            } catch {
                $walk.Unreadable++
                continue
            }
            if ($descriptor.ControlFlags -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) { continue }

            $isContainer = $entry -is [IO.DirectoryInfo]
            $inheritsSource = $false
            foreach ($ace in $descriptor.DiscretionaryAcl) {
                # An ACE of an unknown type does not say whose it is, so it may be the source's.
                if (($ace.AceFlags -band $flagType::Inherited) -and
                    ($ace -isnot [System.Security.AccessControl.KnownAce] -or $ace.SecurityIdentifier.Value -eq $SourceSid)) {
                    $inheritsSource = $true
                    break
                }
            }
            $stale = if ($inheritsSource) { Test-ShareAclStaleSourceAce $parent.Dacl $descriptor $SourceSid $isContainer } else { $false }
            # Only the top-most leftover counts: everything below it inherits from it.
            if ($stale) {
                $walk.Found++
                if ($null -eq $walk.Example) { $walk.Example = $entry.FullName }
                continue
            }
            # What an unchecked entry passes down can still be judged against its DACL.
            if ($null -eq $stale) { $walk.Unreadable++ }
            if ($isContainer) {
                $pending.Enqueue([pscustomobject]@{ Directory = $entry; Dacl = $descriptor.DiscretionaryAcl })
            }
        }
    }
    $walk
}

function Get-ShareAclPropagationResidue {
    param(
        [string]$Path,
        [string]$SourceSid,
        [object[]]$Rules,
        [System.Security.AccessControl.RawSecurityDescriptor]$Descriptor,
        [scriptblock]$OnProgress
    )

    # SetNamedSecurityInfo skips descendants it cannot rewrite and still succeeds, so
    # a written DACL can leave inherited copies of the source rules below it. Returns
    # $null when the rules passed nothing on. Source access that Path itself still
    # inherits, from above or through CREATOR OWNER, is part of what its DACL passes
    # down, so the walk does not report it.
    $flagType = [System.Security.AccessControl.AceFlags]
    $kinds = $flagType::None
    foreach ($rule in $Rules) { $kinds = $kinds -bor ($rule.AceFlags -band ($flagType::ContainerInherit -bor $flagType::ObjectInherit)) }
    if (-not $kinds -or -not [IO.Directory]::Exists($Path)) { return $null }
    Find-ShareAclInheritedSource $Path $Descriptor.DiscretionaryAcl $SourceSid ([bool]($kinds -band $flagType::ObjectInherit)) $OnProgress
}

function Add-ShareAclResidueCheck {
    param(
        [hashtable]$Result,
        [string]$Path,
        [string]$SourceSid,
        [object[]]$Rules,
        [System.Security.AccessControl.RawSecurityDescriptor]$Written,
        [scriptblock]$OnProgress
    )

    $residue = Get-ShareAclPropagationResidue $Path $SourceSid $Rules $Written $OnProgress
    if ($residue.Found -gt 0) {
        $Result.Code = 'fail'
        $Result.Detail = "DACL written, but $($residue.Found) descendant(s) still inherit the source rules, e.g. $($residue.Example). Reset their permissions, then verify again."
    }
    if ($residue.Error) { $Result.Detail += " Its descendants could not be checked: $($residue.Error)" }
    if ($residue.Unreadable -gt 0) { $Result.Detail += " $($residue.Unreadable) descendant(s) could not be checked." }
    $Result
}

function Invoke-ShareAclReplacement {
    param([string]$Path, [string]$SourceSid, [string]$TargetSid, [string]$ApprovedRules, [scriptblock]$OnProgress)

    $live = Get-ShareAclApprovedState $Path $SourceSid $ApprovedRules
    if ($live.Refusal) { return $live.Refusal }

    $replacement = [System.Security.Principal.SecurityIdentifier]::new($TargetSid)
    foreach ($rule in $live.Source) { $rule.SecurityIdentifier = $replacement }

    $isContainer = $live.Acl -is [System.Security.AccessControl.DirectorySecurity]
    $writeSecurity = ConvertTo-ShareAclWriteSecurity $live.Acl $live.Descriptor
    $staged = Get-ShareAclDescriptor $writeSecurity
    $expected = Get-ShareAclRuleSignature @(Get-ShareAclExplicitRules $staged.DiscretionaryAcl $TargetSid)

    $changed = Get-ShareAclConcurrentChangeRefusal $Path $isContainer $live.Snapshot
    if ($changed) { return $changed }
    Set-ShareAclDacl $Path $writeSecurity
    # Written marks a DACL that changed even when the result is a failure, so Verify checks it.
    $result = @{ Code = 'ok'; Detail = "Replaced $($live.Source.Count) explicit rule(s)."; Expected = $expected; Written = $true }
    try {
        $written = Get-ShareAclAccessDescriptor $Path $isContainer
    } catch {
        $result.Detail += " The DACL could not be read back, so descendants were not checked: $($_.Exception.GetBaseException().Message)"
        return $result
    }
    Add-ShareAclResidueCheck $result $Path $SourceSid $live.Source $written $OnProgress
}

function Invoke-ShareAclRemoval {
    param([string]$Path, [string]$SourceSid, [string]$ApprovedRules, [scriptblock]$OnProgress)

    $live = Get-ShareAclApprovedState $Path $SourceSid $ApprovedRules
    if ($live.Refusal) { return $live.Refusal }
    # An empty approval matches a path with no source rules. Writing it would only
    # re-propagate an unchanged DACL through the subtree.
    if ($live.Source.Count -eq 0) {
        return @{ Code = 'noop'; Detail = 'No explicit source rules found. No change made.' }
    }

    $isContainer = $live.Acl -is [System.Security.AccessControl.DirectorySecurity]
    switch (Get-ShareAclRemovalBlock $Path $live.Descriptor $SourceSid $isContainer) {
        'object' { return @{ Code = 'skip'; Detail = 'Removing these rules would leave no Allow rules on this path. No change made.' } }
        'descendants' { return @{ Code = 'skip'; Detail = 'Removing these rules would leave subfolders or files without Allow rules. No change made.' } }
    }

    # Stage the restore before RemoveAce changes the live descriptor.
    $original = ConvertTo-ShareAclWriteSecurity $live.Acl $live.Descriptor
    $dacl = $live.Descriptor.DiscretionaryAcl
    # Removing from the end keeps the indexes still to be removed valid.
    $indexes = @(Get-ShareAclExplicitRuleIndexes $dacl $SourceSid)
    for ($position = $indexes.Count - 1; $position -ge 0; $position--) { $dacl.RemoveAce($indexes[$position]) }

    $writeSecurity = ConvertTo-ShareAclWriteSecurity $live.Acl $live.Descriptor
    $changed = Get-ShareAclConcurrentChangeRefusal $Path $isContainer $live.Snapshot
    if ($changed) { return $changed }
    Set-ShareAclDacl $Path $writeSecurity

    # The guard predicts what the write leaves. If the written DACL proves it wrong,
    # put the original rules back rather than leave the path without access.
    try {
        $written = Get-ShareAclAccessDescriptor $Path $isContainer
    } catch {
        # The approved write succeeded, so the operator has usually just removed their
        # own access. Undoing an approved change on that basis is wrong, and claiming
        # success unchecked is too: report it, keep the change, and let Verify re-check.
        return @{ Code = 'fail'; Expected = ''; Written = $true
            Detail = "Removed $($live.Source.Count) explicit rule(s), but the DACL could not be read back with your rights, so it and its descendants were not checked: $($_.Exception.GetBaseException().Message) Verify with an account that can read this path." }
    }
    if (-not (Test-ShareAclRemovalLeavesAccess $written.DiscretionaryAcl $SourceSid)) {
        try {
            Set-ShareAclDacl $Path $original
        } catch {
            # The removal stands, so Written makes Verify re-check the path.
            return @{ Code = 'fail'; Expected = ''; Written = $true
                Detail = "Removal left no Allow rules, and restoring the original rules FAILED: $($_.Exception.GetBaseException().Message) Restore this path's permissions now." }
        }
        return @{ Code = 'fail'; Detail = 'Removal left no Allow rules; the original rules were restored.'; Expected = '' }
    }

    $result = @{ Code = 'ok'; Detail = "Removed $($live.Source.Count) explicit rule(s)."; Expected = ''; Written = $true }
    Add-ShareAclResidueCheck $result $Path $SourceSid $live.Source $written $OnProgress
}
