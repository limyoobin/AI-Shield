param([ValidateSet('Register','Status','Show','History')][string]$Mode)
$ErrorActionPreference = 'Stop'
$appId = 'AIShield.Local.Downloads'
$linkName = 'AI Shield.lnk'
$identityPath = 'HKCU:\Software\Classes\AppUserModelId\AIShield.Local.Downloads'
$programs = [Environment]::GetFolderPath('Programs')
$destination = Join-Path $programs $linkName
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json

function New-AlertDocument($content) {
    $document = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime]::new()
    $document.LoadXml('<toast activationType="protocol" launch="http://127.0.0.1:8502/?view=downloads"><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
    if ($content.view -ceq 'web') {
        $target = 'http://127.0.0.1:8502/?view=web'
        if ($content.topic -cin @('http', 'brand', 'authority')) { $target += '&warning=' + $content.topic }
        $document.DocumentElement.SetAttribute('launch', $target)
    } elseif ($content.review_id -is [string] -and $content.review_id -cmatch '\A[a-f0-9]{32}\z') {
        $document.DocumentElement.SetAttribute('launch', 'http://127.0.0.1:8502/?view=chat&download=' + $content.review_id)
    }
    $lines = $document.GetElementsByTagName('text')
    [void]$lines.Item(0).AppendChild($document.CreateTextNode([string]$content.title))
    [void]$lines.Item(1).AppendChild($document.CreateTextNode([string]$content.message))
    if ($content.detail) {
        # Two independent text nodes keep the second finding visible when
        # Windows wraps the first one. All document text stays literal.
        $lines.Item(1).SetAttribute('hint-maxLines', '2')
        $third = $document.CreateElement('text')
        $third.SetAttribute('hint-maxLines', '2')
        [void]$third.AppendChild($document.CreateTextNode([string]$content.detail))
        [void]$document.GetElementsByTagName('binding').Item(0).AppendChild($third)
    }
    return $document
}

function Register-AppShortcut {
    $python = [IO.Path]::GetFullPath($payload.python)
    $launcher = [IO.Path]::GetFullPath($payload.launcher)
    if (!(Test-Path -LiteralPath $python -PathType Leaf) -or !(Test-Path -LiteralPath $launcher -PathType Leaf)) {
        return 'unavailable'
    }
    $shell = New-Object -ComObject WScript.Shell
    $arguments = '"' + $launcher + '"'
    if (Test-Path -LiteralPath $destination) {
        $existing = $shell.CreateShortcut($destination)
        if ($existing.TargetPath -ne $python -or $existing.Arguments -ne $arguments) { return 'failed' }
    }
    # WScript can set the launch target. The Windows property store supplies
    # the desktop app identity and the stub CLSID for persistent protocol toasts.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AIShieldShortcutIdentity {
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    struct PropertyKey { public Guid format; public uint id; }
    [StructLayout(LayoutKind.Explicit, Size = 24)]
    struct PropVariant {
        [FieldOffset(0)] public ushort type;
        [FieldOffset(8)] public IntPtr data;
    }
    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore {
        void GetCount(out uint count);
        void GetAt(uint index, out PropertyKey key);
        void GetValue(ref PropertyKey key, out PropVariant value);
        void SetValue(ref PropertyKey key, ref PropVariant value);
        void Commit();
    }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = false)]
    static extern void SHGetPropertyStoreFromParsingName(
        string path, IntPtr bind, uint flags, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out IPropertyStore store);

    public static void Set(string path, string id) {
        var iid = typeof(IPropertyStore).GUID;
        IPropertyStore store;
        SHGetPropertyStoreFromParsingName(path, IntPtr.Zero, 2, ref iid, out store);
        var key = new PropertyKey { format = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), id = 5 };
        var text = new PropVariant { type = 31, data = Marshal.StringToCoTaskMemUni(id) };
        var activator = new PropVariant { type = 72, data = Marshal.AllocCoTaskMem(16) };
        try {
            Marshal.StructureToPtr(new Guid("7D6D6971-4F0F-442D-B221-075EE26E4660"), activator.data, false);
            store.SetValue(ref key, ref text);
            key.id = 26;
            store.SetValue(ref key, ref activator);
            store.Commit();
        } finally {
            Marshal.FreeCoTaskMem(text.data);
            Marshal.FreeCoTaskMem(activator.data);
            Marshal.FinalReleaseComObject(store);
        }
    }
}
'@
    $stage = Join-Path $programs ('AIShield-' + [Guid]::NewGuid().ToString('N') + '.lnk')
    try {
        $link = $shell.CreateShortcut($stage)
        $link.TargetPath = $python
        $link.Arguments = $arguments
        $link.WorkingDirectory = [IO.Path]::GetDirectoryName($launcher)
        $link.Description = 'AI Shield'
        $link.Save()
        [AIShieldShortcutIdentity]::Set($stage, $appId)
        if (Test-Path -LiteralPath $destination) {
            [IO.File]::Copy($stage, $destination, $true)
        } else {
            [IO.File]::Move($stage, $destination)
        }
    } finally {
        if ([IO.File]::Exists($stage)) { [IO.File]::Delete($stage) }
    }
    # Give WinRT a current-user cloud-independent sender identity even before
    # it has created the notification settings database row for a first toast.
    if (!(Test-Path -LiteralPath $identityPath)) { [void](New-Item -Path $identityPath -Force) }
    [void](New-ItemProperty -LiteralPath $identityPath -Name DisplayName -Value 'AI Shield' -PropertyType String -Force)
    [void](New-ItemProperty -LiteralPath $identityPath -Name CustomActivator -Value '{7D6D6971-4F0F-442D-B221-075EE26E4660}' -PropertyType String -Force)
    return 'registered'
}

try {
    if ($Mode -eq 'Register') { Register-AppShortcut; exit }
    if (!(Test-Path -LiteralPath $destination -PathType Leaf)) { 'unavailable'; exit }
    $manager = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]
    if ($Mode -eq 'History') {
        $history = $manager::History
        $records = $history.GetHistory($appId)
        # Windows PowerShell sees IVectorView as System.__ComObject. Its
        # ordinary enumeration or .Count may look empty even for a valid view.
        $listType = $history.GetType().GetMethod('GetHistory', [type[]]@([string])).ReturnType
        $countType = $listType.GetInterfaces() | Where-Object Name -like 'IReadOnlyCollection*' | Select-Object -First 1
        $count = $countType.GetProperty('Count').GetValue($records)
        for ($index = 0; $index -lt $count; $index++) {
            $item = $listType.GetProperty('Item').GetValue($records, [object[]]@([int]$index))
            $xml = [xml]$item.Content.GetXml()
            $lines = $xml.SelectNodes('/toast/visual/binding/text')
            $bodyMatches = if ($payload.detail) {
                $lines.Count -eq 3 -and $lines[2].InnerText -ceq $payload.detail
            } else { $lines.Count -eq 2 }
            if ($bodyMatches -and $lines[0].InnerText -ceq $payload.title -and $lines[1].InnerText -ceq $payload.message) {
                'recorded'; exit
            }
        }
        'absent'; exit
    }
    $notifier = $manager::CreateToastNotifier($appId)
    $senderState = 'Enabled'
    try {
        # PowerShell's property adapter silently substitutes null for a getter
        # that throws. Reflection preserves the HRESULT we need to distinguish.
        $senderState = $notifier.GetType().GetProperty('Setting').GetValue($notifier).ToString()
    } catch {
        # A desktop sender can lack a database row until its first Show call.
        # Only this exact error allows the first request to reach Windows.
        if ($_.Exception.GetBaseException().HResult -ne -2147023728) { throw }
        $senderState = 'FirstRequest'
    }
    switch ($senderState) {
        'DisabledForApplication' { 'disabled_for_app'; exit }
        'DisabledForUser' { 'disabled_by_user'; exit }
        'DisabledByGroupPolicy' { 'disabled_by_policy'; exit }
        'Enabled' {}
        'FirstRequest' {}
        default { 'unavailable'; exit }
    }
    foreach ($hive in ('HKCU:', 'HKLM:')) {
        $policy = Get-ItemProperty -LiteralPath "$hive\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications" -ErrorAction SilentlyContinue
        if ($policy.NoToastApplicationNotification -eq 1) { 'disabled_by_policy'; exit }
    }
    $globalSetting = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\PushNotifications' -ErrorAction SilentlyContinue
    if ($null -ne $globalSetting.ToastEnabled -and $globalSetting.ToastEnabled -eq 0) { 'disabled_by_user'; exit }
    $appSetting = Get-ItemProperty -LiteralPath "HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\$appId" -ErrorAction SilentlyContinue
    if ($null -ne $appSetting.Enabled -and $appSetting.Enabled -eq 0) { 'disabled_for_app'; exit }
    if ($Mode -eq 'Status') {
        if ($senderState -eq 'FirstRequest') { 'ready_for_first_request' } else { 'enabled' }
        exit
    }
    $document = New-AlertDocument $payload
    $toast = [Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType=WindowsRuntime]::new($document)
    $toast.Group = if ($payload.view -ceq 'web') { 'WebAlerts' } else { 'DownloadAlerts' }
    $toast.Tag = [Guid]::NewGuid().ToString('N').Substring(0, 16)
    $toast.ExpirationTime = [DateTimeOffset]::Now.AddHours(12)
    $toast.NotificationMirroring = [Windows.UI.Notifications.NotificationMirroring, Windows.UI.Notifications, ContentType=WindowsRuntime]::Disabled
    $notifier.Show($toast)
    'accepted'
} catch {
    'failed:0x{0:X8}' -f $_.Exception.GetBaseException().HResult
}
