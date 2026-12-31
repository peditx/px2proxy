import type { GameGenre, Language, ServiceCategory, ViewTab } from '../types/proxy';

export interface TranslationDict {
  nav: Record<ViewTab, string>;
  connect: string;
  disconnect: string;
  forceDisconnect: string;
  connecting: string;
  connectFailed: string;
  reconnecting: string;
  reconnectAttempt: string;
  killSwitchActive: string;
  connected: string;
  disconnected: string;
  protected: string;
  unprotected: string;
  home: {
    clickToConnect: string;
    clickToDisconnect: string;
    modeSplit: string;
    modeFull: string;
    modeSystemProxy: string;
    modeDirect: string;
    activeProfile: string;
    change: string;
    healthCheck: string;
    checkNow: string;
    download: string;
    upload: string;
    localProxy: string;
    session: string;
    routedApps: string;
    quickGroups: string;
    activeAppsTitle: string;
    manageAll: string;
    favorites: string;
  };
  categories: Record<'all' | 'favorites' | ServiceCategory, string>;
  apps: {
    title: string;
    subtitle: string;
    searchPlaceholder: string;
    routeAll: string;
    bypassAll: string;
    selectedOnly: string;
    gridView: string;
    tableView: string;
    addCustom: string;
    proxy: string;
    direct: string;
    block: string;
    udp: string;
    udpNodeWarning: string;
    emptyTitle: string;
    emptyDesc: string;
    resetFilter: string;
    customModalTitle: string;
    appNameLabel: string;
    exeLabel: string;
    domainLabel: string;
    categoryLabel: string;
    saveApp: string;
    cancel: string;
    colApp: string;
    colCategory: string;
    colProcess: string;
    websiteOnly: string;
    customArt: string; customIcon: string; customPoster: string; uploadImage: string; imageUrl: string; applyUrl: string; resetDefault: string; close: string;
    colTraffic: string;
    colAction: string;
    colUdp: string;
    refreshLogos: string;
    refreshing: string;
    favoritesEmpty: string;
    configLabel: string;
    defaultConfig: string;
    routingMode: string;
    modeFull: string;
    modeShunt: string;
    modeGameplayDirect: string;
    modeCustom: string;
    tcpRoute: string;
    udpRoute: string;
    routeDirect: string;
    routeConfig: string;
    regionBlockedHint: string;
    cardView: string;
    activeRoutes: string;
    stopAll: string;
    genres: Record<'all' | GameGenre, string>;
  };
  profiles: {
    title: string;
    subtitle: string;
    allRegions: string;
    importUri: string;
    probeLatency: string;
    probeOne: string;
    probeCancel: string;
    probing: string;
    select: string;
    selected: string;
    gamingReady: string;
    importTitle: string;
    importDesc: string;
    importPlaceholder: string;
    importBtn: string;
    importError: string;
    socksEndpoint: string;
    copySocksEndpoint: string;
    socksCopy: string;
    socksCopied: string;
    nodeFailed: string;
    nodeNotStarted: string;
    groupByPing: string;
    pingExcellent: string;
    pingGood: string;
    pingFair: string;
    pingPoor: string;
    pingUntested: string;
    pingTimeout: string;
    realPing: string;
    tcping: string;
    pingStable: string;
    pingUnstable: string;
    deleteConfig: string;
    editProfile: string;
    close: string;
    profileName: string;
    coreEngine: string;
    countryBlankAuto: string;
    autoRunPing: string;
    exitIp: string;
    regionGroup: string;
    autoFromCountry: string;
    hostIp: string;
    port: string;
    favorite: string;
    toggleFavorite: string;
    countryAutoRunPing: string;
    auto: string;
    manual: string;
    jitter: string;
    udpLoss: string;
    favorites: string;
    addWarpTitle: string;
    importSubscribe: string;
    nodes: string;
    country: string;
    syncSubscription: string;
    deleteSubscription: string;
    subscriptionCountryBlank: string;
    subscriptionCountry: string;
    endpoints: string;
    profile: string;
    protocolCore: string;
    source: string;
    loss: string;
    action: string;
    noProfiles: string;
    noProfilesFilter: string;
    mixed: string;
  };
  routes: {
    title: string;
    subtitle: string;
    includeTab: string;
    excludeTab: string;
    blockTab: string;
    addRule: string;
    patternPlaceholder: string;
    notePlaceholder: string;
    configPreview: string;
    copyJson: string;
    downloadJson: string;
    copied: string;
    diagnostics: string;
    stripDefault: string;
  };
  logs: {
    title: string;
    subtitle: string;
    clearLogs: string;
    copyError: string;
    copyAll: string;
    sanitizeNotice: string;
    perAppTraffic: string;
    sessionTraffic: string;
    sessionTrafficHint: string;
    emptyLogs: string;
    copied: string;
  };
  diagnostics: {
    title: string;
    subtitle: string;
    run: string;
    running: string;
    rerun: string;
    neverRun: string;
    checkedAt: string;
    connected: string;
    notConnected: string;
    directExit: string;
    tunnelExit: string;
    noTunnelExit: string;
    sameExitWarning: string;
    differentExitOk: string;
    unknown: string;
    nodesTitle: string;
    noNodes: string;
    runningBadge: string;
    notRunning: string;
    socksPort: string;
    exitIp: string;
    country: string;
    latency: string;
    udp: string;
    udpPass: string;
    udpFail: string;
    udpUnknown: string;
    dnsTitle: string;
    dnsMode: string;
    dnsRemote: string;
    dnsDirect: string;
    dnsPath: string;
    remoteAnswers: string;
    directAnswers: string;
    noAnswers: string;
    dnsOk: string;
    dnsFail: string;
    leakSuspected: string;
    leakOk: string;
    leakCaveat: string;
    notesTitle: string;
    exportBundle: string;
    copyBundle: string;
    copied: string;
    exported: string;
    bundleFailed: string;
    runFailed: string;
  };
  settings: {
    title: string;
    subtitle: string;
    secGeneral: string;
    secTunnel: string;
    secDnsProtection: string;
    secHealth: string;
    secSystem: string;
    secBackup: string;
    language: string;
    languageDesc: string;
    coreEngine: string;
    tunMode: string;
    tunAddress: string;
    tunMtu: string;
    localHost: string;
    localPort: string;
    systemProxyHint: string;
    autoReset: string;
    autoResetDesc: string;
    dnsMode: string;
    remoteDns: string;
    directDns: string;
    directDnsStrategy: string;
    dnsHint: string;
    udpQuic: string;
    udpQuicDesc: string;
    lanBypass: string;
    lanBypassDesc: string;
    ipv6Block: string;
    ipv6BlockDesc: string;
    killSwitch: string;
    killSwitchDesc: string;
    stripDefaultRoute: string;
    stripDefaultRouteDesc: string;
    healthEnabled: string;
    healthHost: string;
    healthInterval: string;
    autoReconnect: string;
    startWithWindows: string;
    minimizeToTray: string;
    trayNotifications: string;
    runAsAdmin: string;
    autoCheckUpdates: string;
    sanitizeLogs: string;
    exportBackup: string;
    resetDefaults: string;
    resetDone: string;
    adminStatus: string;
    adminRunning: string;
    adminNotRunning: string;
    restartAsAdmin: string;
    coresTitle: string;
    coreNotInstalled: string;
    corePinned: string;
    coreVersionMismatch: string;
    coreInstall: string;
    coreReinstall: string;
    coreDownloading: string;
    coreImport: string;
    coreImporting: string;
    coreImported: string;
    coreCheckUpdate: string;
    coreCheckingUpdate: string;
    coreUpdateTo: string;
    coreUpdating: string;
    coreUpToDate: string;
    coreImportHint: string;
  };
  help: {
    title: string;
    subtitle: string;
    versionTitle: string;
    checkUpdates: string;
    upToDate: string;
    checking: string;
    updateAvailable: string;
    download: string;
    updateError: string;
    shortcutsTitle: string;
    licenseTitle: string;
    licenseDesc: string;
    repoLink: string;
    madeBy: string;
    copySanitizedDiag: string;
    copied: string;
  };
}

export const TRANSLATIONS: Record<Language, TranslationDict> = {
  en: {
    nav: {
      home: 'Dashboard',
      apps: 'Apps & Games',
      scanner: 'PC Scanner',
      profiles: 'Profiles',
      routes: 'Split Routes',
      logs: 'Logs & Traffic',
      diagnostics: 'Diagnostics',
      settings: 'Settings',
      remote: 'Remote',
      consoles: 'Consoles',
      help: 'Help',
    },
    connect: 'Connect',
    disconnect: 'Disconnect',
    forceDisconnect: 'Force disconnect',
    connecting: 'Connecting...',
    connectFailed: 'Connection failed',
    reconnecting: 'Reconnecting...',
    reconnectAttempt: 'Attempt {attempt}',
    killSwitchActive: 'Kill switch active — routed traffic is blocked',
    connected: 'Connected',
    disconnected: 'Disconnected',
    protected: 'Tunnel Active',
    unprotected: 'Not Connected',
    home: {
      clickToConnect: 'Click to connect',
      clickToDisconnect: 'Click to disconnect',
      modeSplit: 'Split Tunnel',
      modeFull: 'Full Route',
      modeSystemProxy: 'System Proxy',
      modeDirect: 'Direct',
      activeProfile: 'Active Profile',
      change: 'Change',
      healthCheck: 'TCP Health Check',
      checkNow: 'Probe',
      download: 'Download',
      upload: 'Upload',
      localProxy: 'Mixed Proxy',
      session: 'Session',
      routedApps: 'Routed Apps',
      quickGroups: 'Quick App Groups',
      activeAppsTitle: 'Active in Split Tunnel',
      manageAll: 'Open all logos',
      favorites: 'Favorites',
    },
    categories: {
      all: 'All',
      favorites: 'Favorites',
      games: 'Games',
      discord: 'Discord',
      launchers: 'Launchers',
      ai: 'AI',
      music: 'Music',
      social: 'Social',
      consoles: 'Consoles',
      nvidia: 'NVIDIA',
      daw: 'Music Production',
      video: 'Video Editing',
      financial: 'Financial',
      cs2markets: 'CS2 Markets',
    },
    apps: {
      title: 'Apps, Games & Services',
      subtitle: 'Per-process Windows split tunneling with official brand icons and UDP forwarding.',
      searchPlaceholder: 'Search games, Discord, AI, .exe or domain...',
      routeAll: 'Route visible',
      bypassAll: 'Bypass visible',
      selectedOnly: 'Routed only',
      gridView: 'Grid',
      tableView: 'Table',
      addCustom: 'Add .exe',
      proxy: 'Proxy',
      direct: 'Direct',
      block: 'Block',
      udp: 'UDP',
      udpNodeWarning: 'The active node is an HTTP proxy and cannot carry UDP, so game/voice UDP will not connect. Pick another node type.',
      emptyTitle: 'No matching applications',
      emptyDesc: 'Clear your search query or select another category.',
      resetFilter: 'Reset filters',
      customModalTitle: 'Add Custom Windows App',
      appNameLabel: 'Application Name',
      exeLabel: 'Process Executable (.exe)',
      domainLabel: 'Domains (comma separated)',
      categoryLabel: 'Category',
      saveApp: 'Save Rule',
      cancel: 'Cancel',
      colApp: 'Application',
      colCategory: 'Category',
      colProcess: 'Process / Domain',
      websiteOnly: 'Website',
      customArt: 'Custom icon / poster', customIcon: 'Icon', customPoster: 'Poster', uploadImage: 'Upload image', imageUrl: 'https image URL', applyUrl: 'Apply URL', resetDefault: 'Reset to default', close: 'Close',
      colTraffic: 'Traffic',
      colAction: 'Route',
      colUdp: 'UDP',
      refreshLogos: 'Refresh logos',
      refreshing: 'Refreshing…',
      favoritesEmpty: 'No favorites yet — star an app to pin it here.',
      configLabel: 'Config',
      defaultConfig: 'Default (active)',
      routingMode: 'Routing',
      modeFull: 'Full (TCP+UDP via config)',
      modeShunt: 'Shunt (selective)',
      modeGameplayDirect: 'Gameplay direct (TCP config, UDP direct)',
      modeCustom: 'Custom (TCP/UDP separate)',
      tcpRoute: 'TCP',
      udpRoute: 'UDP',
      routeDirect: 'Direct',
      routeConfig: 'Via config',
      regionBlockedHint: 'Region-blocked both sides: keep Full — shunt/direct UDP will not enter the game.',
      cardView: 'Cards',
      activeRoutes: '{count} active routes',
      stopAll: 'Stop all',
      genres: { all: 'All games', fps: 'FPS', 'battle-royale': 'Battle Royale', moba: 'MOBA & Strategy', rpg: 'RPG', racing: 'Racing', sports: 'Sports', survival: 'Survival', other: 'Other' },
    },
    profiles: {
      title: 'Profiles & Configs',
      subtitle: 'VLESS, VMess, Hysteria 2, Trojan, WireGuard, SOCKS5 & HTTP.',
      allRegions: 'All Regions',
      importUri: 'Import URI',
      probeLatency: 'Stability test (SOCKS + UDP)',
      probeOne: 'Test',
      probeCancel: 'Cancel test',
      probing: 'Testing...',
      select: 'Use',
      selected: 'Active',
      gamingReady: 'Low-jitter UDP',
      importTitle: 'Import Profile URI',
      importDesc: 'Paste a vless://, vmess://, hysteria2://, hy2://, trojan://, ss://, socks5://, http://, or wg:// URI.',
      importPlaceholder: 'hysteria2://user@your-server.example:443?sni=your-server.example#Frankfurt-HY2',
      importBtn: 'Import Profile',
      importError: 'Invalid URI scheme. Supported: vless, vmess, hysteria2, hy2, trojan, ss, socks5, http, wg.',
      socksEndpoint: 'SOCKS5 endpoint',
      copySocksEndpoint: 'Copy SOCKS5 endpoint',
      socksCopy: 'Copy',
      socksCopied: 'Copied',
      nodeFailed: 'Failed to start',
      nodeNotStarted: 'Not started — only the active and app-assigned configs run',
      groupByPing: 'Group by ping',
      pingExcellent: 'Excellent · ≤60 ms',
      pingGood: 'Good · 61–120 ms',
      pingFair: 'Fair · 121–200 ms',
      pingPoor: 'Poor · >200 ms',
      pingUntested: 'Not tested yet',
      pingTimeout: 'Timeout / unreachable',
      realPing: 'Real ping (SOCKS)',
      tcping: 'TCPing (server only)',
      pingStable: 'Stable',
      pingUnstable: 'Unstable',
      deleteConfig: 'Delete config',
      editProfile: 'Edit Profile',
      close: 'Close',
      profileName: 'Profile Name',
      coreEngine: 'Core Engine',
      countryBlankAuto: 'Country (blank = auto by exit IP)',
      autoRunPing: 'Auto (run ping test)',
      exitIp: 'Exit IP',
      regionGroup: 'Region group',
      autoFromCountry: 'Auto (from country)',
      hostIp: 'Host / IP',
      port: 'Port',
      favorite: 'Favorite',
      toggleFavorite: 'Toggle favorite config',
      countryAutoRunPing: 'Country: auto — run ping test',
      auto: 'auto',
      manual: 'manual',
      jitter: 'jitter',
      udpLoss: 'UDP loss',
      favorites: 'Favorites',
      addWarpTitle: 'Add a Cloudflare WARP node (Aether) — no server needed',
      importSubscribe: 'Import / Subscribe',
      nodes: 'nodes',
      country: 'Country',
      syncSubscription: 'Sync subscription',
      deleteSubscription: 'Delete subscription',
      subscriptionCountryBlank: 'Subscription country (blank = auto)',
      subscriptionCountry: 'Subscription country',
      endpoints: 'endpoints',
      profile: 'Profile',
      protocolCore: 'Protocol / Core',
      source: 'Source',
      loss: 'Loss',
      action: 'Action',
      noProfiles: 'No profiles yet. Add a Cloudflare WARP node — no server needed — or import your own server configs.',
      noProfilesFilter: 'No profiles match the current filter.',
      mixed: 'Mixed',
    },
    routes: {
      title: 'Split Routes & Config',
      subtitle: 'Manage INCLUDE, EXCLUDE, and BLOCK destinations and export sing-box / Xray JSON.',
      includeTab: 'INCLUDE',
      excludeTab: 'EXCLUDE',
      blockTab: 'BLOCK',
      addRule: 'Add rule',
      patternPlaceholder: 'geosite:discord, domain or 192.168.0.0/16',
      notePlaceholder: 'Label',
      configPreview: 'Generated Core Config',
      copyJson: 'Copy JSON',
      downloadJson: 'Download JSON',
      copied: 'Copied',
      diagnostics: 'Default route stripping active in Split mode (0.0.0.0/0 excluded)',
      stripDefault: 'Split mode isolates selected processes without hijacking unselected apps.',
    },
    logs: {
      title: 'Logs & Traffic History',
      subtitle: 'Live engine logs, sanitized diagnostics, and per-app byte counters.',
      clearLogs: 'Clear logs',
      copyError: 'Copy latest error',
      copyAll: 'Copy all logs',
      sanitizeNotice: 'Auto-sanitization strips UUIDs, passwords, and tokens when copying.',
      perAppTraffic: 'Per-App Traffic Counters',
      sessionTraffic: 'Session Traffic (this connection)',
      sessionTrafficHint: 'Bytes counted for the current session only; resets on reconnect.',
      emptyLogs: 'Log buffer is empty.',
      copied: 'Copied',
    },
    diagnostics: {
      title: 'Diagnostics',
      subtitle: 'Real exit IPs, per-node latency and UDP, and a DNS leak check — measured live, not guessed.',
      run: 'Run diagnostics',
      running: 'Running checks...',
      rerun: 'Run again',
      neverRun: 'No diagnostics run yet. Connect first for tunnel results, then run the checks.',
      checkedAt: 'Checked at',
      connected: 'Connected',
      notConnected: 'Not connected',
      directExit: 'Direct exit (no tunnel)',
      tunnelExit: 'Tunnel exit',
      noTunnelExit: 'No tunnel exit measured — connect and run again.',
      sameExitWarning: 'Tunnel exit matches your direct exit. Traffic may be bypassing the tunnel, or this node exits through your own network.',
      differentExitOk: 'Tunnel exit differs from your direct exit, as expected.',
      unknown: 'Unknown',
      nodesTitle: 'Nodes',
      noNodes: 'No nodes to check.',
      runningBadge: 'Running',
      notRunning: 'Not running',
      socksPort: 'SOCKS5 port',
      exitIp: 'Exit IP',
      country: 'Country',
      latency: 'Latency',
      udp: 'UDP',
      udpPass: 'UDP OK',
      udpFail: 'UDP failed',
      udpUnknown: 'UDP not tested',
      dnsTitle: 'DNS',
      dnsMode: 'Mode',
      dnsRemote: 'Remote resolver',
      dnsDirect: 'Direct resolver',
      dnsPath: 'Resolution path',
      remoteAnswers: 'Remote answers',
      directAnswers: 'Direct answers',
      noAnswers: 'No answers',
      dnsOk: 'OK',
      dnsFail: 'Failed',
      leakSuspected: 'Possible DNS leak suspected',
      leakOk: 'No DNS leak suspected',
      leakCaveat: 'This is a heuristic based on resolver answers, not proof: CDN/anycast replies can differ legitimately, and a clean result here does not guarantee no leak in every app.',
      notesTitle: 'Notes',
      exportBundle: 'Export bundle',
      copyBundle: 'Copy bundle',
      copied: 'Copied',
      exported: 'Bundle exported',
      bundleFailed: 'Diagnostics bundle failed',
      runFailed: 'Diagnostics failed',
    },
    settings: {
      title: 'Settings',
      subtitle: 'All core tunnel, WinDivert/Wintun, DNS, IPv6, health check, tray, and localization controls.',
      secGeneral: 'Language & Interface',
      secTunnel: 'Core & Virtual Adapter (TUN)',
      secDnsProtection: 'DNS, IPv6 & Protection',
      secHealth: 'Connectivity Health Check',
      secSystem: 'Windows System & Tray',
      secBackup: 'Data & Backup',
      language: 'Display Language',
      languageDesc: 'Auto-switches RTL/LTR layout direction immediately.',
      coreEngine: 'Tunnel Core Engine',
      tunMode: 'Packet Capture Mode',
      tunAddress: 'Wintun IPv4 Subnet',
      tunMtu: 'TUN MTU Size',
      localHost: 'Local Proxy Host',
      localPort: 'Mixed Proxy Port',
      systemProxyHint: 'Sets the Windows system proxy to the mixed proxy while connected and restores your previous settings on disconnect. Per-app routing does not apply in this mode.',
      autoReset: 'Auto-reset stale listener',
      autoResetDesc: 'Cleanly restarts 127.0.0.1 listener when switching profiles or waking from sleep.',
      dnsMode: 'DNS Routing Mode',
      remoteDns: 'Remote DoH / DNS Server',
      directDns: 'Direct DNS Server',
      directDnsStrategy: 'Direct DNS Transport',
      dnsHint: 'Remote names resolve through the tunnel (DoH); direct names use the direct resolver. Changing DNS while connected reconnects and flushes the Windows DNS cache.',
      udpQuic: 'UDP / QUIC Forwarding',
      udpQuicDesc: 'Enable SOCKS5 UDP associate and QUIC routing for Discord voice and games.',
      lanBypass: 'Bypass Local LAN',
      lanBypassDesc: 'Exclude 192.168.0.0/16, 10.0.0.0/8, printers, and local devices.',
      ipv6Block: 'IPv6 Leak Protection',
      ipv6BlockDesc: 'Block unmanaged IPv6 fallback routes outside the active tunnel.',
      killSwitch: 'Kill Switch',
      killSwitchDesc: 'Drop selected app traffic if the tunnel drops unexpectedly.',
      stripDefaultRoute: 'Strip 0.0.0.0/0 in Split Mode',
      stripDefaultRouteDesc: 'Prevents VPN adapters from overriding direct routes for unselected Windows apps.',
      healthEnabled: 'Enable TCP Health Check',
      healthHost: 'Probe Endpoint',
      healthInterval: 'Check Interval (sec)',
      autoReconnect: 'Auto-reconnect on drop',
      startWithWindows: 'Start with Windows',
      minimizeToTray: 'Minimize to system tray',
      trayNotifications: 'Tray notifications (connect / error)',
      runAsAdmin: 'Administrator mode (WinDivert / Route)',
      autoCheckUpdates: 'Auto-check GitHub releases',
      sanitizeLogs: 'Sanitize secrets in copied logs',
      exportBackup: 'Export Backup JSON',
      resetDefaults: 'Reset Defaults',
      resetDone: 'Defaults restored',
      adminStatus: 'Administrator status',
      adminRunning: 'Running elevated — WinDivert per-app routing is available.',
      adminNotRunning: 'Not elevated — per-app routing (WinDivert) needs Administrator. Restart elevated to enable it.',
      restartAsAdmin: 'Restart as Admin',
      coresTitle: 'Tunnel Cores',
      coreNotInstalled: 'not installed',
      corePinned: 'pinned',
      coreVersionMismatch: 'differs from pinned',
      coreInstall: 'Install',
      coreReinstall: 'Reinstall',
      coreDownloading: 'Downloading…',
      coreImport: 'Import from file',
      coreImporting: 'Importing…',
      coreImported: 'Imported →',
      coreCheckUpdate: 'Check update',
      coreCheckingUpdate: 'Checking…',
      coreUpdateTo: 'Update to',
      coreUpdating: 'Updating…',
      coreUpToDate: 'Up to date',
      coreImportHint: 'No GitHub access? Download the core release .zip (or the .exe) elsewhere and import it here.',
    },
    help: {
      title: 'Help & About px2proxy',
      subtitle: 'Windows split-tunneling client with per-app routing and UDP forwarding.',
      versionTitle: 'Build & Release Check',
      checkUpdates: 'Check for updates',
      upToDate: 'You are on the latest release.',
      checking: 'Checking GitHub...',
      updateAvailable: 'New version available:',
      download: 'Download',
      updateError: 'Update check failed — check your connection.',
      shortcutsTitle: 'Keyboard Shortcuts',
      licenseTitle: 'Open-Source Foundation',
      licenseDesc: 'Built with sing-box, Xray-core, Wintun, WinDivert, and WireGuard.',
      repoLink: 'px2proxy on GitHub',
      madeBy: 'Made by',
      copySanitizedDiag: 'Copy sanitized diagnostics',
      copied: 'Copied',
    },
  },
  fa: {
    nav: {
      home: 'داشبورد',
      apps: 'بازی‌ها و اپ‌ها',
      scanner: 'اسکن سیستم',
      profiles: 'پروفایل‌ها',
      routes: 'مسیرهای اسپلیت',
      logs: 'لاگ و ترافیک',
      diagnostics: 'عیب‌یابی',
      settings: 'تنظیمات',
      remote: 'ریموت',
      consoles: 'کنسول‌ها',
      help: 'راهنما',
    },
    connect: 'اتصال',
    disconnect: 'قطع اتصال',
    forceDisconnect: 'قطع اجباری',
    connecting: 'در حال اتصال...',
    connectFailed: 'اتصال ناموفق بود',
    reconnecting: 'در حال اتصال مجدد...',
    reconnectAttempt: 'تلاش {attempt}',
    killSwitchActive: 'کیل سوئیچ فعال است — ترافیک برنامه‌های منتخب مسدود شده',
    connected: 'متصل',
    disconnected: 'قطع',
    protected: 'تونل فعال است',
    unprotected: 'متصل نیستید',
    home: {
      clickToConnect: 'برای اتصال کلیک کنید',
      clickToDisconnect: 'برای قطع اتصال کلیک کنید',
      modeSplit: 'اسپلیت تونل',
      modeFull: 'فول روت',
      modeSystemProxy: 'پروکسی سیستم',
      modeDirect: 'مستقیم',
      activeProfile: 'پروفایل فعال',
      change: 'تعویض',
      healthCheck: 'تست سلامت TCP',
      checkNow: 'تست',
      download: 'دانلود',
      upload: 'آپلود',
      localProxy: 'پروکسی محلی',
      session: 'مدت اتصال',
      routedApps: 'اپ‌های فعال',
      quickGroups: 'گروه‌های سریع',
      activeAppsTitle: 'در حال عبور از تونل',
      manageAll: 'همه لوگوها',
      favorites: 'علاقه‌مندی‌ها',
    },
    categories: {
      all: 'همه',
      favorites: 'علاقه‌مندی‌ها',
      games: 'بازی‌ها',
      discord: 'دیسکورد',
      launchers: 'لانچرها',
      ai: 'هوش مصنوعی',
      music: 'موزیک',
      social: 'اجتماعی',
      consoles: 'کنسول‌ها',
      nvidia: 'انویدیا',
      daw: 'تولید موسیقی (DAW)',
      video: 'ویرایش ویدیو',
      financial: 'مالی و ترید',
      cs2markets: 'مارکت‌های CS2',
    },
    apps: {
      title: 'بازی‌ها، دیسکورد و سرویس‌ها',
      subtitle: 'اسپلیت‌تونل ویندوز به ازای هر فایل اجرایی با لوگوهای اصلی و فوروارد UDP.',
      searchPlaceholder: 'جستجوی بازی، دیسکورد، هوش مصنوعی، .exe یا دامنه...',
      routeAll: 'فعال همه',
      bypassAll: 'بای‌پس همه',
      selectedOnly: 'فقط فعال‌ها',
      gridView: 'شبکه',
      tableView: 'جدول',
      addCustom: 'افزودن .exe',
      proxy: 'پروکسی',
      direct: 'مستقیم',
      block: 'مسدود',
      udp: 'UDP',
      udpNodeWarning: 'نود فعال از نوع HTTP است و UDP را عبور نمی‌دهد، پس UDP بازی/ویس وصل نمی‌شود. نوع دیگری از نود انتخاب کنید.',
      emptyTitle: 'برنامه‌ای یافت نشد',
      emptyDesc: 'عبارت جستجو را پاک کنید یا دسته‌بندی دیگری را انتخاب کنید.',
      resetFilter: 'ریست فیلتر',
      customModalTitle: 'افزودن برنامه ویندوزی جدید',
      appNameLabel: 'نام برنامه',
      exeLabel: 'فایل اجرایی (.exe)',
      domainLabel: 'دامنه‌ها (با کاما)',
      categoryLabel: 'دسته‌بندی',
      saveApp: 'ذخیره',
      cancel: 'انصراف',
      colApp: 'برنامه',
      colCategory: 'دسته',
      colProcess: 'فایل / دامنه',
      websiteOnly: 'وب‌سایت',
      customArt: 'آیکون / پوستر سفارشی', customIcon: 'آیکون', customPoster: 'پوستر', uploadImage: 'آپلود تصویر', imageUrl: 'آدرس https تصویر', applyUrl: 'اعمال آدرس', resetDefault: 'بازنشانی به پیش‌فرض', close: 'بستن',
      colTraffic: 'حجم',
      colAction: 'مسیر',
      colUdp: 'UDP',
      refreshLogos: 'نوسازی لوگوها',
      refreshing: 'در حال نوسازی…',
      favoritesEmpty: 'هنوز علاقه‌مندی نداری — یک برنامه را ستاره بزن تا اینجا سنجاق شود.',
      configLabel: 'کانفیگ',
      defaultConfig: 'پیش‌فرض (فعال)',
      routingMode: 'مسیریابی',
      modeFull: 'کامل (TCP و UDP از کانفیگ)',
      modeShunt: 'شانت (انتخابی)',
      modeGameplayDirect: 'گیم‌پلی مستقیم (TCP از کانفیگ، UDP مستقیم)',
      modeCustom: 'سفارشی (TCP و UDP جدا)',
      tcpRoute: 'TCP',
      udpRoute: 'UDP',
      routeDirect: 'مستقیم',
      routeConfig: 'از کانفیگ',
      regionBlockedHint: 'از هر دو طرف برای منطقه بسته است: روی «کامل» بماند — شانت یا UDP مستقیم وارد بازی نمی‌شود.',
      cardView: 'کارت بزرگ',
      activeRoutes: '{count} مسیر فعال همزمان',
      stopAll: 'توقف همه',
      genres: { all: 'همه بازی‌ها', fps: 'شوتر اول‌شخص', 'battle-royale': 'بتل‌رویال', moba: 'موبا و استراتژیک', rpg: 'نقش‌آفرینی', racing: 'مسابقه‌ای', sports: 'ورزشی', survival: 'بقا', other: 'سایر' },
    },
    profiles: {
      title: 'پروفایل‌ها و سرورها',
      subtitle: 'VLESS، VMess، Hysteria 2، Trojan، WireGuard، SOCKS5 و HTTP.',
      allRegions: 'همه مناطق',
      importUri: 'افزودن لینک',
      probeLatency: 'تست پایداری (SOCKS + UDP)',
      probeOne: 'تست',
      probeCancel: 'لغو تست',
      probing: 'در حال تست...',
      select: 'انتخاب',
      selected: 'فعال',
      gamingReady: 'UDP گیمینگ',
      importTitle: 'وارد کردن لینک پروفایل',
      importDesc: 'لینک vless://، vmess://، hysteria2://، hy2://، trojan://، ss://، socks5://، http:// یا wg:// را وارد کنید.',
      importPlaceholder: 'hysteria2://user@your-server.example:443?sni=your-server.example#Frankfurt-HY2',
      importBtn: 'افزودن',
      importError: 'لینک نامعتبر است.',
      socksEndpoint: 'اندپوینت SOCKS5',
      copySocksEndpoint: 'کپی اندپوینت SOCKS5',
      socksCopy: 'کپی',
      socksCopied: 'کپی شد',
      nodeFailed: 'شروع نشد',
      nodeNotStarted: 'شروع نشده — فقط کانفیگ فعال و کانفیگ‌های تخصیص‌یافته به برنامه‌ها اجرا می‌شوند',
      groupByPing: 'گروه‌بندی بر اساس پینگ',
      pingExcellent: 'عالی · حداکثر ۶۰ میلی‌ثانیه',
      pingGood: 'خوب · ۶۱ تا ۱۲۰ میلی‌ثانیه',
      pingFair: 'متوسط · ۱۲۱ تا ۲۰۰ میلی‌ثانیه',
      pingPoor: 'ضعیف · بیش از ۲۰۰ میلی‌ثانیه',
      pingUntested: 'هنوز تست نشده',
      pingTimeout: 'تایم‌اوت / در دسترس نیست',
      realPing: 'پینگ واقعی (SOCKS)',
      tcping: 'TCPing (فقط سرور)',
      pingStable: 'پایدار',
      pingUnstable: 'ناپایدار',
      deleteConfig: 'حذف کانفیگ',
      editProfile: 'ویرایش پروفایل',
      close: 'بستن',
      profileName: 'نام پروفایل',
      coreEngine: 'موتور هسته',
      countryBlankAuto: 'کشور (خالی = خودکار از IP خروجی)',
      autoRunPing: 'خودکار (تست پینگ بزن)',
      exitIp: 'IP خروجی',
      regionGroup: 'گروه منطقه',
      autoFromCountry: 'خودکار (از کشور)',
      hostIp: 'هاست / IP',
      port: 'پورت',
      favorite: 'علاقه‌مندی',
      toggleFavorite: 'تغییر علاقه‌مندی کانفیگ',
      countryAutoRunPing: 'کشور: خودکار — تست پینگ بزن',
      auto: 'خودکار',
      manual: 'دستی',
      jitter: 'جیتر',
      udpLoss: 'از دست رفتن UDP',
      favorites: 'علاقه‌مندی‌ها',
      addWarpTitle: 'افزودن نود Cloudflare WARP (Aether) — بدون نیاز به سرور',
      importSubscribe: 'وارد کردن / اشتراک',
      nodes: 'نود',
      country: 'کشور',
      syncSubscription: 'همگام‌سازی اشتراک',
      deleteSubscription: 'حذف اشتراک',
      subscriptionCountryBlank: 'کشور اشتراک (خالی = خودکار)',
      subscriptionCountry: 'کشور اشتراک',
      endpoints: 'نقطه پایانی',
      profile: 'پروفایل',
      protocolCore: 'پروتکل / هسته',
      source: 'منبع',
      loss: 'از دست رفتن',
      action: 'عملیات',
      noProfiles: 'هنوز پروفایلی نیست. یک نود Cloudflare WARP اضافه کن — بدون نیاز به سرور — یا کانفیگ‌های خودت را وارد کن.',
      noProfilesFilter: 'هیچ پروفایلی با فیلتر فعلی نمی‌خواند.',
      mixed: 'ترکیبی',
    },
    routes: {
      title: 'مسیرهای اسپلیت و خروجی JSON',
      subtitle: 'مدیریت لیست‌های INCLUDE، EXCLUDE و BLOCK و دریافت کانفیگ sing-box / Xray.',
      includeTab: 'INCLUDE',
      excludeTab: 'EXCLUDE',
      blockTab: 'BLOCK',
      addRule: 'افزودن',
      patternPlaceholder: 'geosite:discord یا 192.168.0.0/16',
      notePlaceholder: 'برچسب',
      configPreview: 'خروجی کانفیگ هسته',
      copyJson: 'کپی JSON',
      downloadJson: 'دانلود JSON',
      copied: 'کپی شد',
      diagnostics: 'حذف مسیر پیش‌فرض 0.0.0.0/0 در حالت اسپلیت فعال است',
      stripDefault: 'برنامه‌های انتخاب‌نشده مستقیم و بدون اختلال کار می‌کنند.',
    },
    logs: {
      title: 'لاگ‌ها و تاریخچه ترافیک',
      subtitle: 'رویدادهای زنده هسته، پاک‌سازی خودکار اطلاعات حساس و مصرف هر برنامه.',
      clearLogs: 'پاک کردن لاگ',
      copyError: 'کپی آخرین خطا',
      copyAll: 'کپی همه لاگ‌ها',
      sanitizeNotice: 'هنگام کپی، UUID و رمزها به صورت خودکار سانسور می‌شوند.',
      perAppTraffic: 'مصرف ترافیک به تفکیک برنامه',
      sessionTraffic: 'ترافیک این نشست (اتصال فعلی)',
      sessionTrafficHint: 'فقط بایت‌های نشست فعلی شمرده می‌شود و با اتصال مجدد صفر می‌شود.',
      emptyLogs: 'لیست لاگ‌ها خالی است.',
      copied: 'کپی شد',
    },
    diagnostics: {
      title: 'عیب‌یابی',
      subtitle: 'آی‌پی خروجی واقعی، تأخیر و UDP هر کانفیگ و بررسی نشت DNS — اندازه‌گیری زنده، نه حدس.',
      run: 'اجرای عیب‌یابی',
      running: 'در حال بررسی...',
      rerun: 'اجرای دوباره',
      neverRun: 'هنوز عیب‌یابی اجرا نشده است. برای نتیجه تونل اول متصل شوید، بعد بررسی را اجرا کنید.',
      checkedAt: 'زمان بررسی',
      connected: 'متصل',
      notConnected: 'متصل نیستید',
      directExit: 'خروجی مستقیم (بدون تونل)',
      tunnelExit: 'خروجی تونل',
      noTunnelExit: 'خروجی تونلی اندازه‌گیری نشد — متصل شوید و دوباره اجرا کنید.',
      sameExitWarning: 'خروجی تونل با خروجی مستقیم شما یکی است. ممکن است ترافیک از تونل رد نشود، یا این کانفیگ از شبکه خودتان خارج شود.',
      differentExitOk: 'خروجی تونل با خروجی مستقیم فرق دارد؛ همان‌طور که انتظار می‌رود.',
      unknown: 'نامشخص',
      nodesTitle: 'کانفیگ‌ها',
      noNodes: 'کانفیگی برای بررسی نیست.',
      runningBadge: 'در حال اجرا',
      notRunning: 'اجرا نشده',
      socksPort: 'پورت SOCKS5',
      exitIp: 'آی‌پی خروجی',
      country: 'کشور',
      latency: 'تأخیر',
      udp: 'UDP',
      udpPass: 'UDP سالم',
      udpFail: 'UDP ناموفق',
      udpUnknown: 'UDP تست نشده',
      dnsTitle: 'DNS',
      dnsMode: 'حالت',
      dnsRemote: 'DNS ریموت',
      dnsDirect: 'DNS مستقیم',
      dnsPath: 'مسیر حل نام',
      remoteAnswers: 'پاسخ‌های ریموت',
      directAnswers: 'پاسخ‌های مستقیم',
      noAnswers: 'پاسخی نیست',
      dnsOk: 'سالم',
      dnsFail: 'ناموفق',
      leakSuspected: 'احتمال نشت DNS وجود دارد',
      leakOk: 'نشتی در DNS دیده نشد',
      leakCaveat: 'این نتیجه بر اساس پاسخ‌های DNS یک حدس آگاهانه است، نه اثبات قطعی: پاسخ‌های CDN/anycast می‌توانند به‌درستی متفاوت باشند و نتیجه تمیز اینجا تضمین نمی‌کند که هیچ برنامه‌ای نشت ندارد.',
      notesTitle: 'یادداشت‌ها',
      exportBundle: 'خروجی بسته عیب‌یابی',
      copyBundle: 'کپی بسته عیب‌یابی',
      copied: 'کپی شد',
      exported: 'بسته عیب‌یابی ذخیره شد',
      bundleFailed: 'تهیه بسته عیب‌یابی ناموفق بود',
      runFailed: 'عیب‌یابی ناموفق بود',
    },
    settings: {
      title: 'تنظیمات',
      subtitle: 'تمام تنظیمات هسته، Wintun/WinDivert، DNS، IPv6، سیستم تری و زبان.',
      secGeneral: 'زبان و رابط کاربری',
      secTunnel: 'هسته و آداپتور مجازی (TUN)',
      secDnsProtection: 'DNS، IPv6 و محافظت‌ها',
      secHealth: 'تست سلامت اتصال',
      secSystem: 'سیستم ویندوز و تری',
      secBackup: 'پشتیبان‌گیری و داده',
      language: 'زبان برنامه',
      languageDesc: 'تغییر فوری جهت چیدمان راست‌به‌چپ / چپ‌به‌راست.',
      coreEngine: 'موتور تونل',
      tunMode: 'حالت دریافت بسته',
      tunAddress: 'آدرس Wintun',
      tunMtu: 'اندازه MTU',
      localHost: 'هاست پروکسی محلی',
      localPort: 'پورت پروکسی ترکیبی',
      systemProxyHint: 'هنگام اتصال، پروکسی سیستم ویندوز روی پروکسی ترکیبی تنظیم و هنگام قطع، تنظیمات قبلی شما برگردانده می‌شود. مسیریابی به‌ازای هر برنامه در این حالت اعمال نمی‌شود.',
      autoReset: 'ریست خودکار شنونده قدیمی',
      autoResetDesc: 'راه‌اندازی مجدد تمیز 127.0.0.1 هنگام تعویض سرور.',
      dnsMode: 'حالت مسیریابی DNS',
      remoteDns: 'سرور DNS / DoH',
      directDns: 'سرور DNS مستقیم',
      directDnsStrategy: 'روش انتقال DNS مستقیم',
      dnsHint: 'نام‌های ریموت از داخل تونل (DoH) حل می‌شوند و نام‌های مستقیم با DNS مستقیم. تغییر DNS هنگام اتصال، اتصال را تازه و کش DNS ویندوز را پاک می‌کند.',
      udpQuic: 'فوروارد UDP / QUIC',
      udpQuicDesc: 'لازم برای ویس دیسکورد و بازی‌های آنلاین.',
      lanBypass: 'بای‌پس شبکه محلی LAN',
      lanBypassDesc: 'مستثنا کردن 192.168.0.0/16 و دستگاه‌های شبکه داخلی.',
      ipv6Block: 'مسدودسازی نشت IPv6',
      ipv6BlockDesc: 'جلوگیری از خروج ترافیک IPv6 خارج از تونل.',
      killSwitch: 'کیل سوئیچ',
      killSwitchDesc: 'قطع ترافیک برنامه‌های منتخب در صورت قطعی ناگهانی تونل.',
      stripDefaultRoute: 'حذف مسیر 0.0.0.0/0 در حالت اسپلیت',
      stripDefaultRouteDesc: 'جلوگیری از تسخیر کل سیستم توسط آداپتور VPN.',
      healthEnabled: 'تست سلامت TCP فعال باشد',
      healthHost: 'آدرس تست',
      healthInterval: 'بازه بررسی (ثانیه)',
      autoReconnect: 'اتصال مجدد خودکار',
      startWithWindows: 'اجرا همراه با ویندوز',
      minimizeToTray: 'کوچک کردن در System Tray',
      trayNotifications: 'اعلان‌های تری (اتصال / خطا)',
      runAsAdmin: 'اجرا با دسترسی ادمین',
      autoCheckUpdates: 'بررسی خودکار آپدیت گیت‌هاب',
      sanitizeLogs: 'حذف کلیدها هنگام کپی لاگ',
      exportBackup: 'خروجی بکاپ JSON',
      resetDefaults: 'بازنشانی پیش‌فرض',
      resetDone: 'بازنشانی انجام شد',
      adminStatus: 'وضعیت دسترسی ادمین',
      adminRunning: 'در حال اجرا با دسترسی ادمین — مسیریابی WinDivert فعال است.',
      adminNotRunning: 'بدون دسترسی ادمین — مسیریابی هر-برنامه‌ای (WinDivert) به ادمین نیاز دارد. با دسترسی دوباره اجرا کنید.',
      restartAsAdmin: 'اجرا با دسترسی ادمین',
      coresTitle: 'هسته‌های تونل',
      coreNotInstalled: 'نصب نشده',
      corePinned: 'نسخه‌ی پین‌شده',
      coreVersionMismatch: 'با نسخه‌ی پین‌شده فرق دارد',
      coreInstall: 'نصب',
      coreReinstall: 'نصب دوباره',
      coreDownloading: 'در حال دانلود…',
      coreImport: 'ایمپورت از فایل',
      coreImporting: 'در حال ایمپورت…',
      coreImported: 'ایمپورت شد ←',
      coreCheckUpdate: 'بررسی آپدیت',
      coreCheckingUpdate: 'در حال بررسی…',
      coreUpdateTo: 'آپدیت به',
      coreUpdating: 'در حال آپدیت…',
      coreUpToDate: 'به‌روز است',
      coreImportHint: 'به گیت‌هاب دسترسی نداری؟ فایل .zip ریلیز هسته (یا .exe آن) را جای دیگری دانلود کن و همین‌جا ایمپورت کن.',
    },
    help: {
      title: 'راهنما و درباره px2proxy',
      subtitle: 'کلاینت اسپلیت‌تونل ویندوز با مسیریابی per-app و فوروارد UDP.',
      versionTitle: 'بررسی نسخه جدید',
      checkUpdates: 'بررسی آپدیت',
      upToDate: 'آخرین نسخه نصب است.',
      checking: 'در حال بررسی گیت‌هاب...',
      updateAvailable: 'نسخه جدید موجود است:',
      download: 'دانلود',
      updateError: 'بررسی به‌روزرسانی ناموفق بود — اتصال را بررسی کنید.',
      shortcutsTitle: 'میانبرهای کیبورد',
      licenseTitle: 'معماری متن‌باز',
      licenseDesc: 'ساخته‌شده با sing-box، Xray، Wintun، WinDivert و WireGuard.',
      repoLink: 'مشاهده px2proxy در GitHub',
      madeBy: 'ساخته‌شده توسط',
      copySanitizedDiag: 'کپی گزارش تشخیصی امن',
      copied: 'کپی شد',
    },
  },
  ru: {
    nav: {
      home: 'Главная',
      apps: 'Игры и аппы',
      scanner: 'Скан ПК',
      profiles: 'Профили',
      routes: 'Маршруты',
      logs: 'Логи и трафик',
      diagnostics: 'Diagnostics',
      settings: 'Настройки',
      remote: 'Remote',
      consoles: 'Consoles',
      help: 'Справка',
    },
    connect: 'Подключить',
    disconnect: 'Отключить',
    forceDisconnect: 'Принудительно отключить',
    connecting: 'Подключение...',
    connectFailed: 'Не удалось подключиться',
    reconnecting: 'Reconnecting...',
    reconnectAttempt: 'Attempt {attempt}',
    killSwitchActive: 'Kill switch active — routed traffic is blocked',
    connected: 'Подключено',
    disconnected: 'Отключено',
    protected: 'Туннель активен',
    unprotected: 'Нет подключения',
    home: {
      clickToConnect: 'Нажмите для подключения',
      clickToDisconnect: 'Нажмите для отключения',
      modeSplit: 'Split Tunnel',
      modeFull: 'Полный маршрут',
      modeSystemProxy: 'Системный прокси',
      modeDirect: 'Напрямую',
      activeProfile: 'Активный профиль',
      change: 'Сменить',
      healthCheck: 'TCP Проверка',
      checkNow: 'Тест',
      download: 'Загрузка',
      upload: 'Отдача',
      localProxy: 'Mixed прокси',
      session: 'Сессия',
      routedApps: 'В туннеле',
      quickGroups: 'Быстрые группы',
      activeAppsTitle: 'Активные в Split Tunnel',
      manageAll: 'Все логотипы',
      favorites: 'Избранное',
    },
    categories: {
      all: 'Все',
      favorites: 'Избранное',
      games: 'Игры',
      discord: 'Discord',
      launchers: 'Лаунчеры',
      ai: 'ИИ',
      music: 'Музыка',
      social: 'Соцсети',
      consoles: 'Консоли',
      nvidia: 'NVIDIA',
      daw: 'Музыкальное производство',
      video: 'Видеомонтаж',
      financial: 'Финансы',
      cs2markets: 'Рынки CS2',
    },
    apps: {
      title: 'Игры, Discord и сервисы',
      subtitle: 'Раздельное туннелирование Windows по процессам с официальными логотипами и UDP.',
      searchPlaceholder: 'Поиск игр, Discord, ИИ, .exe или домена...',
      routeAll: 'В туннель все',
      bypassAll: 'Напрямую все',
      selectedOnly: 'Активные',
      gridView: 'Сетка',
      tableView: 'Таблица',
      addCustom: 'Добавить .exe',
      proxy: 'Прокси',
      direct: 'Прямо',
      block: 'Блок',
      udp: 'UDP',
      udpNodeWarning: 'Активный узел — HTTP-прокси, он не передаёт UDP, поэтому UDP игр/голоса не подключится. Выберите узел другого типа.',
      emptyTitle: 'Ничего не найдено',
      emptyDesc: 'Сбросьте поиск или выберите другую категорию.',
      resetFilter: 'Сбросить',
      customModalTitle: 'Добавить приложение Windows',
      appNameLabel: 'Название',
      exeLabel: 'Процесс (.exe)',
      domainLabel: 'Домены (через запятую)',
      categoryLabel: 'Категория',
      saveApp: 'Сохранить',
      cancel: 'Отмена',
      colApp: 'Приложение',
      colCategory: 'Категория',
      colProcess: 'Процесс / Домен',
      websiteOnly: 'Веб-сайт',
      customArt: 'Своя иконка / постер', customIcon: 'Иконка', customPoster: 'Постер', uploadImage: 'Загрузить изображение', imageUrl: 'URL изображения https', applyUrl: 'Применить URL', resetDefault: 'Сбросить', close: 'Закрыть',
      colTraffic: 'Трафик',
      colAction: 'Маршрут',
      colUdp: 'UDP',
      refreshLogos: 'Обновить логотипы',
      refreshing: 'Обновление…',
      favoritesEmpty: 'Пока нет избранного — отметьте приложение звёздочкой.',
      configLabel: 'Config',
      defaultConfig: 'Default (active)',
      routingMode: 'Routing',
      modeFull: 'Full (TCP+UDP via config)',
      modeShunt: 'Shunt (selective)',
      modeGameplayDirect: 'Gameplay direct (TCP config, UDP direct)',
      modeCustom: 'Custom (TCP/UDP separate)',
      tcpRoute: 'TCP',
      udpRoute: 'UDP',
      routeDirect: 'Direct',
      routeConfig: 'Via config',
      regionBlockedHint: 'Region-blocked both sides: keep Full — shunt/direct UDP will not enter the game.',
      cardView: 'Карточки',
      activeRoutes: '{count} активных маршрутов',
      stopAll: 'Стоп всё',
      genres: { all: 'Все игры', fps: 'FPS', 'battle-royale': 'Battle Royale', moba: 'MOBA', rpg: 'RPG', racing: 'Гонки', sports: 'Спорт', survival: 'Выживание', other: 'Другие' },
    },
    profiles: {
      title: 'Профили и серверы',
      subtitle: 'VLESS, VMess, Hysteria 2, Trojan, WireGuard, SOCKS5 и HTTP.',
      allRegions: 'Все регионы',
      importUri: 'Импорт URI',
      probeLatency: 'Реальный пинг',
      probeOne: 'Тест',
      probeCancel: 'Отменить тест',
      probing: 'Проверка...',
      select: 'Выбрать',
      selected: 'Активен',
      gamingReady: 'UDP для игр',
      importTitle: 'Импорт URI профиля',
      importDesc: 'Поддержка vless://, vmess://, hysteria2://, hy2://, trojan://, ss://, socks5://, http://, wg://.',
      importPlaceholder: 'hysteria2://user@your-server.example:443?sni=your-server.example#Frankfurt-HY2',
      importBtn: 'Импорт',
      importError: 'Неверный формат URI.',
      socksEndpoint: 'SOCKS5 endpoint',
      copySocksEndpoint: 'Copy SOCKS5 endpoint',
      socksCopy: 'Copy',
      socksCopied: 'Copied',
      nodeFailed: 'Failed to start',
      nodeNotStarted: 'Not started — only the active and app-assigned configs run',
      groupByPing: 'Group by ping',
      pingExcellent: 'Excellent · ≤60 ms',
      pingGood: 'Good · 61–120 ms',
      pingFair: 'Fair · 121–200 ms',
      pingPoor: 'Poor · >200 ms',
      pingUntested: 'Not tested yet',
      pingTimeout: 'Timeout / unreachable',
      realPing: 'Real ping (SOCKS)',
      tcping: 'TCPing (server only)',
      pingStable: 'Stable',
      pingUnstable: 'Unstable',
      deleteConfig: 'Удалить конфигурацию',
      editProfile: 'Редактировать профиль',
      close: 'Закрыть',
      profileName: 'Название профиля',
      coreEngine: 'Ядро',
      countryBlankAuto: 'Страна (пусто = авто по выходному IP)',
      autoRunPing: 'Авто (запустите тест пинга)',
      exitIp: 'Выходной IP',
      regionGroup: 'Группа региона',
      autoFromCountry: 'Авто (по стране)',
      hostIp: 'Хост / IP',
      port: 'Порт',
      favorite: 'Избранное',
      toggleFavorite: 'Переключить избранное',
      countryAutoRunPing: 'Страна: авто — запустите тест пинга',
      auto: 'авто',
      manual: 'вручную',
      jitter: 'джиттер',
      udpLoss: 'потери UDP',
      favorites: 'Избранное',
      addWarpTitle: 'Добавить узел Cloudflare WARP (Aether) — сервер не нужен',
      importSubscribe: 'Импорт / Подписка',
      nodes: 'узлов',
      country: 'Страна',
      syncSubscription: 'Синхронизировать подписку',
      deleteSubscription: 'Удалить подписку',
      subscriptionCountryBlank: 'Страна подписки (пусто = авто)',
      subscriptionCountry: 'Страна подписки',
      endpoints: 'конечных точек',
      profile: 'Профиль',
      protocolCore: 'Протокол / Ядро',
      source: 'Источник',
      loss: 'Потери',
      action: 'Действие',
      noProfiles: 'Профилей пока нет. Добавьте узел Cloudflare WARP — сервер не нужен — или импортируйте свои конфигурации.',
      noProfilesFilter: 'Нет профилей по текущему фильтру.',
      mixed: 'Смешанно',
    },
    routes: {
      title: 'Маршруты и экспорт JSON',
      subtitle: 'Управление списками INCLUDE, EXCLUDE и BLOCK, экспорт sing-box / Xray.',
      includeTab: 'INCLUDE',
      excludeTab: 'EXCLUDE',
      blockTab: 'BLOCK',
      addRule: 'Добавить',
      patternPlaceholder: 'geosite:discord или 192.168.0.0/16',
      notePlaceholder: 'Метка',
      configPreview: 'Конфигурация ядра',
      copyJson: 'Копировать JSON',
      downloadJson: 'Скачать JSON',
      copied: 'Скопировано',
      diagnostics: 'Удаление 0.0.0.0/0 активно в режиме Split',
      stripDefault: 'Остальные приложения работают напрямую.',
    },
    logs: {
      title: 'Логи и история трафика',
      subtitle: 'Журнал работы ядра, очистка секретов и счётчики трафика по приложениям.',
      clearLogs: 'Очистить логи',
      copyError: 'Копировать ошибку',
      copyAll: 'Копировать все',
      sanitizeNotice: 'UUID, пароли и ключи автоматически скрываются при копировании.',
      perAppTraffic: 'Трафик по приложениям',
      sessionTraffic: 'Session Traffic (this connection)',
      sessionTrafficHint: 'Bytes counted for the current session only; resets on reconnect.',
      emptyLogs: 'Журнал пуст.',
      copied: 'Скопировано',
    },
    diagnostics: {
      title: 'Diagnostics',
      subtitle: 'Real exit IPs, per-node latency and UDP, and a DNS leak check — measured live, not guessed.',
      run: 'Run diagnostics',
      running: 'Running checks...',
      rerun: 'Run again',
      neverRun: 'No diagnostics run yet. Connect first for tunnel results, then run the checks.',
      checkedAt: 'Checked at',
      connected: 'Connected',
      notConnected: 'Not connected',
      directExit: 'Direct exit (no tunnel)',
      tunnelExit: 'Tunnel exit',
      noTunnelExit: 'No tunnel exit measured — connect and run again.',
      sameExitWarning: 'Tunnel exit matches your direct exit. Traffic may be bypassing the tunnel, or this node exits through your own network.',
      differentExitOk: 'Tunnel exit differs from your direct exit, as expected.',
      unknown: 'Unknown',
      nodesTitle: 'Nodes',
      noNodes: 'No nodes to check.',
      runningBadge: 'Running',
      notRunning: 'Not running',
      socksPort: 'SOCKS5 port',
      exitIp: 'Exit IP',
      country: 'Country',
      latency: 'Latency',
      udp: 'UDP',
      udpPass: 'UDP OK',
      udpFail: 'UDP failed',
      udpUnknown: 'UDP not tested',
      dnsTitle: 'DNS',
      dnsMode: 'Mode',
      dnsRemote: 'Remote resolver',
      dnsDirect: 'Direct resolver',
      dnsPath: 'Resolution path',
      remoteAnswers: 'Remote answers',
      directAnswers: 'Direct answers',
      noAnswers: 'No answers',
      dnsOk: 'OK',
      dnsFail: 'Failed',
      leakSuspected: 'Possible DNS leak suspected',
      leakOk: 'No DNS leak suspected',
      leakCaveat: 'This is a heuristic based on resolver answers, not proof: CDN/anycast replies can differ legitimately, and a clean result here does not guarantee no leak in every app.',
      notesTitle: 'Notes',
      exportBundle: 'Export bundle',
      copyBundle: 'Copy bundle',
      copied: 'Copied',
      exported: 'Bundle exported',
      bundleFailed: 'Diagnostics bundle failed',
      runFailed: 'Diagnostics failed',
    },
    settings: {
      title: 'Настройки',
      subtitle: 'Полные настройки ядра, Wintun/WinDivert, DNS, IPv6, трея и языка.',
      secGeneral: 'Язык и интерфейс',
      secTunnel: 'Ядро и виртуальный адаптер (TUN)',
      secDnsProtection: 'DNS, IPv6 и защита',
      secHealth: 'Проверка доступности',
      secSystem: 'Система Windows и трей',
      secBackup: 'Резервное копирование',
      language: 'Язык интерфейса',
      languageDesc: 'Автоматическое переключение RTL/LTR.',
      coreEngine: 'Ядро туннеля',
      tunMode: 'Режим перехвата',
      tunAddress: 'Подсеть Wintun',
      tunMtu: 'MTU интерфейса',
      localHost: 'Локальный хост',
      localPort: 'Порт mixed прокси',
      systemProxyHint: 'Sets the Windows system proxy while connected and restores the previous settings on disconnect.',
      autoReset: 'Автосброс слушателя',
      autoResetDesc: 'Перезапуск 127.0.0.1 при смене профиля.',
      dnsMode: 'Режим DNS',
      remoteDns: 'Удалённый DNS / DoH',
      directDns: 'Direct DNS Server',
      directDnsStrategy: 'Direct DNS Transport',
      dnsHint: 'Remote names resolve through the tunnel (DoH); direct names use the direct resolver.',
      udpQuic: 'Проброс UDP / QUIC',
      udpQuicDesc: 'Необходимо для голоса Discord и игр.',
      lanBypass: 'Обход локальной сети LAN',
      lanBypassDesc: 'Исключить 192.168.0.0/16 и 10.0.0.0/8.',
      ipv6Block: 'Блокировка утечек IPv6',
      ipv6BlockDesc: 'Запрет неуправляемого IPv6 вне туннеля.',
      killSwitch: 'Kill Switch',
      killSwitchDesc: 'Блокировать трафик при обрыве туннеля.',
      stripDefaultRoute: 'Срезать 0.0.0.0/0 в Split режиме',
      stripDefaultRouteDesc: 'Предотвращает перехват всего системного трафика.',
      healthEnabled: 'Включить TCP проверку',
      healthHost: 'Адрес проверки',
      healthInterval: 'Интервал (сек)',
      autoReconnect: 'Автопереподключение',
      startWithWindows: 'Запуск с Windows',
      minimizeToTray: 'Сворачивать в трей',
      trayNotifications: 'Уведомления в трее',
      runAsAdmin: 'Права администратора',
      autoCheckUpdates: 'Проверка обновлений GitHub',
      sanitizeLogs: 'Скрывать ключи в логах',
      exportBackup: 'Экспорт JSON',
      resetDefaults: 'Сброс',
      resetDone: 'Сброшено',
      adminStatus: 'Статус администратора',
      adminRunning: 'Запущено с правами администратора — маршрутизация WinDivert по приложениям доступна.',
      adminNotRunning: 'Без повышения прав — для маршрутизации по приложениям (WinDivert) нужен администратор. Перезапустите от администратора.',
      restartAsAdmin: 'Перезапуск от админа',
      coresTitle: 'Ядра туннеля',
      coreNotInstalled: 'не установлено',
      corePinned: 'закреплённая версия',
      coreVersionMismatch: 'отличается от закреплённой',
      coreInstall: 'Установить',
      coreReinstall: 'Переустановить',
      coreDownloading: 'Загрузка…',
      coreImport: 'Импорт из файла',
      coreImporting: 'Импорт…',
      coreImported: 'Импортировано →',
      coreCheckUpdate: 'Проверить обновление',
      coreCheckingUpdate: 'Проверка…',
      coreUpdateTo: 'Обновить до',
      coreUpdating: 'Обновление…',
      coreUpToDate: 'Актуально',
      coreImportHint: 'Нет доступа к GitHub? Скачайте .zip релиза ядра (или .exe) в другом месте и импортируйте здесь.',
    },
    help: {
      title: 'Справка о px2proxy',
      subtitle: 'Windows split-tunnel клиент с per-app маршрутизацией и пробросом UDP.',
      versionTitle: 'Проверка обновлений',
      checkUpdates: 'Проверить',
      upToDate: 'Установлена последняя версия.',
      checking: 'Проверка...',
      updateAvailable: 'Доступна новая версия:',
      download: 'Скачать',
      updateError: 'Не удалось проверить обновления — проверьте соединение.',
      shortcutsTitle: 'Горячие клавиши',
      licenseTitle: 'Открытый код',
      licenseDesc: 'Построено на sing-box, Xray-core, Wintun, WinDivert и WireGuard.',
      repoLink: 'px2proxy на GitHub',
      madeBy: 'Сделано',
      copySanitizedDiag: 'Копировать диагностику',
      copied: 'Скопировано',
    },
  },
  zh: {
    nav: {
      home: '仪表盘',
      apps: '游戏与应用',
      scanner: '扫描电脑',
      profiles: '节点配置',
      routes: '分流规则',
      logs: '日志与流量',
      diagnostics: 'Diagnostics',
      settings: '设置',
      remote: 'Remote',
      consoles: 'Consoles',
      help: '帮助',
    },
    connect: '连接',
    disconnect: '断开',
    forceDisconnect: '强制断开',
    connecting: '连接中...',
    connectFailed: '连接失败',
    reconnecting: 'Reconnecting...',
    reconnectAttempt: 'Attempt {attempt}',
    killSwitchActive: 'Kill switch active — routed traffic is blocked',
    connected: '已连接',
    disconnected: '未连接',
    protected: '隧道已激活',
    unprotected: '未受保护',
    home: {
      clickToConnect: '点击连接',
      clickToDisconnect: '点击断开',
      modeSplit: '分流模式',
      modeFull: '全局路由',
      modeSystemProxy: '系统代理',
      modeDirect: '直连',
      activeProfile: '当前节点',
      change: '切换',
      healthCheck: 'TCP 健康检查',
      checkNow: '检测',
      download: '下行',
      upload: '上行',
      localProxy: '本地混合代理',
      session: '会话时长',
      routedApps: '已分流应用',
      quickGroups: '快捷应用组',
      activeAppsTitle: '当前走隧道的应用',
      manageAll: '查看全部图标',
      favorites: '收藏夹',
    },
    categories: {
      all: '全部',
      favorites: '收藏夹',
      games: '游戏',
      discord: 'Discord',
      launchers: '启动器',
      ai: 'AI 服务',
      music: '音乐',
      social: '社交',
      consoles: '主机',
      nvidia: 'NVIDIA',
      daw: '音乐制作',
      video: '视频剪辑',
      financial: '金融',
      cs2markets: 'CS2 市场',
    },
    apps: {
      title: '游戏、Discord 与应用',
      subtitle: '基于 Windows 进程的分流控制，内置真实品牌图标与 UDP/QUIC 转发。',
      searchPlaceholder: '搜索游戏、Discord、AI、.exe 或域名...',
      routeAll: '全部代理',
      bypassAll: '全部直连',
      selectedOnly: '仅已代理',
      gridView: '图标',
      tableView: '列表',
      addCustom: '添加 .exe',
      proxy: '代理',
      direct: '直连',
      block: '拦截',
      udp: 'UDP',
      udpNodeWarning: '当前节点是 HTTP 代理，无法传输 UDP，游戏/语音 UDP 将无法连接。请选择其他类型的节点。',
      emptyTitle: '未找到匹配应用',
      emptyDesc: '请清空搜索或切换分类。',
      resetFilter: '重置筛选',
      customModalTitle: '添加自定义 Windows 应用',
      appNameLabel: '应用名称',
      exeLabel: '可执行文件 (.exe)',
      domainLabel: '域名（逗号分隔）',
      categoryLabel: '分类',
      saveApp: '保存',
      cancel: '取消',
      colApp: '应用',
      colCategory: '分类',
      colProcess: '进程 / 域名',
      websiteOnly: '网站',
      customArt: '自定义图标/海报', customIcon: '图标', customPoster: '海报', uploadImage: '上传图片', imageUrl: 'https 图片地址', applyUrl: '应用地址', resetDefault: '恢复默认', close: '关闭',
      colTraffic: '流量',
      colAction: '路由',
      colUdp: 'UDP',
      refreshLogos: '刷新图标',
      refreshing: '刷新中…',
      favoritesEmpty: '还没有收藏夹——给应用加星即可固定到这里。',
      configLabel: 'Config',
      defaultConfig: 'Default (active)',
      routingMode: 'Routing',
      modeFull: 'Full (TCP+UDP via config)',
      modeShunt: 'Shunt (selective)',
      modeGameplayDirect: 'Gameplay direct (TCP config, UDP direct)',
      modeCustom: 'Custom (TCP/UDP separate)',
      tcpRoute: 'TCP',
      udpRoute: 'UDP',
      routeDirect: 'Direct',
      routeConfig: 'Via config',
      regionBlockedHint: 'Region-blocked both sides: keep Full — shunt/direct UDP will not enter the game.',
      cardView: '大卡片',
      activeRoutes: '{count} 条活动路由',
      stopAll: '全部停止',
      genres: { all: '全部游戏', fps: 'FPS', 'battle-royale': '大逃杀', moba: 'MOBA', rpg: 'RPG', racing: '竞速', sports: '体育', survival: '生存', other: '其他' },
    },
    profiles: {
      title: '节点配置',
      subtitle: '支持 VLESS、VMess、Hysteria 2、Trojan、WireGuard、SOCKS5 与 HTTP。',
      allRegions: '全部地区',
      importUri: '导入链接',
      probeLatency: '真实延迟测试',
      probeOne: '测试',
      probeCancel: '取消测试',
      probing: '测试中...',
      select: '使用',
      selected: '当前',
      gamingReady: '低抖动 UDP',
      importTitle: '导入代理 URI',
      importDesc: '支持 vless://、vmess://、hysteria2://、hy2://、trojan://、ss://、socks5://、http://、wg://。',
      importPlaceholder: 'hysteria2://user@your-server.example:443?sni=your-server.example#Frankfurt-HY2',
      importBtn: '导入',
      importError: 'URI 格式无效。',
      socksEndpoint: 'SOCKS5 endpoint',
      copySocksEndpoint: 'Copy SOCKS5 endpoint',
      socksCopy: 'Copy',
      socksCopied: 'Copied',
      nodeFailed: 'Failed to start',
      nodeNotStarted: 'Not started — only the active and app-assigned configs run',
      groupByPing: 'Group by ping',
      pingExcellent: 'Excellent · ≤60 ms',
      pingGood: 'Good · 61–120 ms',
      pingFair: 'Fair · 121–200 ms',
      pingPoor: 'Poor · >200 ms',
      pingUntested: 'Not tested yet',
      pingTimeout: 'Timeout / unreachable',
      realPing: 'Real ping (SOCKS)',
      tcping: 'TCPing (server only)',
      pingStable: 'Stable',
      pingUnstable: 'Unstable',
      deleteConfig: '删除配置',
      editProfile: '编辑配置',
      close: '关闭',
      profileName: '配置名称',
      coreEngine: '核心引擎',
      countryBlankAuto: '国家（留空 = 按出口 IP 自动）',
      autoRunPing: '自动（运行延迟测试）',
      exitIp: '出口 IP',
      regionGroup: '区域组',
      autoFromCountry: '自动（按国家）',
      hostIp: '主机 / IP',
      port: '端口',
      favorite: '收藏',
      toggleFavorite: '切换收藏配置',
      countryAutoRunPing: '国家：自动 — 运行延迟测试',
      auto: '自动',
      manual: '手动',
      jitter: '抖动',
      udpLoss: 'UDP 丢包',
      favorites: '收藏',
      addWarpTitle: '添加 Cloudflare WARP 节点 (Aether) — 无需服务器',
      importSubscribe: '导入 / 订阅',
      nodes: '个节点',
      country: '国家',
      syncSubscription: '同步订阅',
      deleteSubscription: '删除订阅',
      subscriptionCountryBlank: '订阅国家（留空 = 自动）',
      subscriptionCountry: '订阅国家',
      endpoints: '个端点',
      profile: '配置',
      protocolCore: '协议 / 核心',
      source: '来源',
      loss: '丢包',
      action: '操作',
      noProfiles: '暂无配置。添加 Cloudflare WARP 节点 — 无需服务器 — 或导入自己的服务器配置。',
      noProfilesFilter: '没有符合当前筛选的配置。',
      mixed: '混合',
    },
    routes: {
      title: '分流规则与 JSON 导出',
      subtitle: '管理 INCLUDE、EXCLUDE 与 BLOCK 列表，导出 sing-box / Xray 配置。',
      includeTab: 'INCLUDE',
      excludeTab: 'EXCLUDE',
      blockTab: 'BLOCK',
      addRule: '添加',
      patternPlaceholder: 'geosite:discord 或 192.168.0.0/16',
      notePlaceholder: '备注',
      configPreview: '生成的内核配置',
      copyJson: '复制 JSON',
      downloadJson: '下载 JSON',
      copied: '已复制',
      diagnostics: '分流模式已自动剥离 0.0.0.0/0 默认路由',
      stripDefault: '未选择的应用保持直连不受影响。',
    },
    logs: {
      title: '日志与流量历史',
      subtitle: '实时内核日志、敏感信息脱敏与应用流量统计。',
      clearLogs: '清空日志',
      copyError: '复制最新错误',
      copyAll: '复制全部日志',
      sanitizeNotice: '复制时自动隐藏 UUID、密码和密钥。',
      perAppTraffic: '按应用统计流量',
      sessionTraffic: 'Session Traffic (this connection)',
      sessionTrafficHint: 'Bytes counted for the current session only; resets on reconnect.',
      emptyLogs: '日志为空。',
      copied: '已复制',
    },
    diagnostics: {
      title: 'Diagnostics',
      subtitle: 'Real exit IPs, per-node latency and UDP, and a DNS leak check — measured live, not guessed.',
      run: 'Run diagnostics',
      running: 'Running checks...',
      rerun: 'Run again',
      neverRun: 'No diagnostics run yet. Connect first for tunnel results, then run the checks.',
      checkedAt: 'Checked at',
      connected: 'Connected',
      notConnected: 'Not connected',
      directExit: 'Direct exit (no tunnel)',
      tunnelExit: 'Tunnel exit',
      noTunnelExit: 'No tunnel exit measured — connect and run again.',
      sameExitWarning: 'Tunnel exit matches your direct exit. Traffic may be bypassing the tunnel, or this node exits through your own network.',
      differentExitOk: 'Tunnel exit differs from your direct exit, as expected.',
      unknown: 'Unknown',
      nodesTitle: 'Nodes',
      noNodes: 'No nodes to check.',
      runningBadge: 'Running',
      notRunning: 'Not running',
      socksPort: 'SOCKS5 port',
      exitIp: 'Exit IP',
      country: 'Country',
      latency: 'Latency',
      udp: 'UDP',
      udpPass: 'UDP OK',
      udpFail: 'UDP failed',
      udpUnknown: 'UDP not tested',
      dnsTitle: 'DNS',
      dnsMode: 'Mode',
      dnsRemote: 'Remote resolver',
      dnsDirect: 'Direct resolver',
      dnsPath: 'Resolution path',
      remoteAnswers: 'Remote answers',
      directAnswers: 'Direct answers',
      noAnswers: 'No answers',
      dnsOk: 'OK',
      dnsFail: 'Failed',
      leakSuspected: 'Possible DNS leak suspected',
      leakOk: 'No DNS leak suspected',
      leakCaveat: 'This is a heuristic based on resolver answers, not proof: CDN/anycast replies can differ legitimately, and a clean result here does not guarantee no leak in every app.',
      notesTitle: 'Notes',
      exportBundle: 'Export bundle',
      copyBundle: 'Copy bundle',
      copied: 'Copied',
      exported: 'Bundle exported',
      bundleFailed: 'Diagnostics bundle failed',
      runFailed: 'Diagnostics failed',
    },
    settings: {
      title: '设置',
      subtitle: '完整同步内核、Wintun/WinDivert、DNS、IPv6 与托盘设置。',
      secGeneral: '语言与界面',
      secTunnel: '内核与虚拟网卡 (TUN)',
      secDnsProtection: 'DNS、IPv6 与防护',
      secHealth: '连通性健康检查',
      secSystem: 'Windows 系统与托盘',
      secBackup: '数据与备份',
      language: '界面语言',
      languageDesc: '即时切换中/英/俄/波斯语及 RTL/LTR 方向。',
      coreEngine: '隧道内核',
      tunMode: '数据包捕获模式',
      tunAddress: 'Wintun 网段',
      tunMtu: 'MTU 大小',
      localHost: '本地监听地址',
      localPort: '混合代理端口',
      systemProxyHint: 'Sets the Windows system proxy while connected and restores the previous settings on disconnect.',
      autoReset: '自动重置陈旧监听',
      autoResetDesc: '切换节点或唤醒时干净重启 127.0.0.1。',
      dnsMode: 'DNS 路由模式',
      remoteDns: '远程 DNS / DoH',
      directDns: 'Direct DNS Server',
      directDnsStrategy: 'Direct DNS Transport',
      dnsHint: 'Remote names resolve through the tunnel (DoH); direct names use the direct resolver.',
      udpQuic: 'UDP / QUIC 转发',
      udpQuicDesc: 'Discord 语音与在线游戏必需。',
      lanBypass: '绕过局域网 LAN',
      lanBypassDesc: '排除 192.168.0.0/16 与 10.0.0.0/8。',
      ipv6Block: 'IPv6 泄漏防护',
      ipv6BlockDesc: '阻止未受管的 IPv6 流量绕过隧道。',
      killSwitch: '断流保护 (Kill Switch)',
      killSwitchDesc: '隧道意外断开时阻断所选应用流量。',
      stripDefaultRoute: '分流模式剥离 0.0.0.0/0',
      stripDefaultRouteDesc: '防止 VPN 适配器接管未选中的应用。',
      healthEnabled: '启用 TCP 健康检查',
      healthHost: '探测目标',
      healthInterval: '检查间隔（秒）',
      autoReconnect: '断线自动重连',
      startWithWindows: '开机自启动',
      minimizeToTray: '最小化到系统托盘',
      trayNotifications: '托盘通知',
      runAsAdmin: '管理员模式 (WinDivert)',
      autoCheckUpdates: '自动检查 GitHub 更新',
      sanitizeLogs: '复制日志时自动脱敏',
      exportBackup: '导出备份 JSON',
      resetDefaults: '恢复默认',
      resetDone: '已恢复默认设置',
      adminStatus: '管理员状态',
      adminRunning: '已提权运行 — WinDivert 按应用路由可用。',
      adminNotRunning: '未提权 — 按应用路由 (WinDivert) 需要管理员。请以管理员身份重新启动。',
      restartAsAdmin: '以管理员重启',
      coresTitle: '隧道内核',
      coreNotInstalled: '未安装',
      corePinned: '锁定版本',
      coreVersionMismatch: '与锁定版本不同',
      coreInstall: '安装',
      coreReinstall: '重新安装',
      coreDownloading: '下载中…',
      coreImport: '从文件导入',
      coreImporting: '导入中…',
      coreImported: '已导入 →',
      coreCheckUpdate: '检查更新',
      coreCheckingUpdate: '检查中…',
      coreUpdateTo: '更新到',
      coreUpdating: '更新中…',
      coreUpToDate: '已是最新',
      coreImportHint: '无法访问 GitHub？在其他地方下载内核发布的 .zip（或 .exe），然后在此导入。',
    },
    help: {
      title: '帮助与关于 px2proxy',
      subtitle: 'Windows 分流客户端，支持按应用路由与 UDP 转发。',
      versionTitle: '版本更新检查',
      checkUpdates: '检查更新',
      upToDate: '已是最新版本。',
      checking: '正在检查...',
      updateAvailable: '有新版本：',
      download: '下载',
      updateError: '检查更新失败——请检查网络。',
      shortcutsTitle: '快捷键',
      licenseTitle: '开源基础',
      licenseDesc: '基于 sing-box、Xray、Wintun、WinDivert 与 WireGuard 构建。',
      repoLink: '访问 px2proxy GitHub',
      madeBy: 'Made by',
      copySanitizedDiag: '复制脱敏诊断报告',
      copied: '已复制',
    },
  },
};
