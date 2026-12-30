package osdetect

// discoverLinuxApps probes standard log locations across RHEL/Alma/Rocky/CentOS,
// Debian/Ubuntu, SUSE, Alpine, web servers, mail servers, WAFs, control panels, and K8s.
func discoverLinuxApps(p FSProbe) []AppSource {
	candidates := []AppSource{
		// Auth / SSH
		{App: "sshd", Service: "sshd", LogPath: "/var/log/secure", Format: "syslog"},
		{App: "sshd", Service: "sshd", LogPath: "/var/log/auth.log", Format: "syslog"},
		// Web servers
		{App: "apache", Service: "httpd", LogPath: "/var/log/httpd/access_log", Format: "combined"},
		{App: "apache2", Service: "httpd", LogPath: "/var/log/apache2/access.log", Format: "combined"},
		{App: "nginx", Service: "httpd", LogPath: "/var/log/nginx/error.log", Format: "nginx_error"},
		{App: "nginx", Service: "httpd", LogPath: "/var/log/nginx/access.log", Format: "combined"},
		{App: "litespeed", Service: "httpd", LogPath: "/usr/local/lsws/logs/error.log", Format: "lsws"},
		{App: "caddy", Service: "json_ja4", LogPath: "/var/log/caddy/access.log", Format: "json_ja4"},
		{App: "traefik", Service: "json_ja4", LogPath: "/var/log/traefik/access.log", Format: "json_ja4"},
		// WAFs
		{App: "modsecurity", Service: "modsecurity", LogPath: "/var/log/httpd/modsec_audit.log", Format: "modsec"},
		{App: "modsecurity", Service: "modsecurity", LogPath: "/var/log/apache2/modsec_audit.log", Format: "modsec"},
		{App: "coraza", Service: "coraza", LogPath: "/var/log/coraza/audit.log", Format: "coraza_json"},
		// Mail servers
		{App: "mail", Service: "mail", LogPath: "/var/log/maillog", Format: "syslog"},
		{App: "mail", Service: "mail", LogPath: "/var/log/mail.log", Format: "syslog"},
		{App: "exim", Service: "mail", LogPath: "/var/log/exim/mainlog", Format: "exim"},
		{App: "exim4", Service: "mail", LogPath: "/var/log/exim4/mainlog", Format: "exim"},
		// Control panels
		{App: "directadmin", Service: "directadmin", LogPath: "/var/log/directadmin/login.log", Format: "directadmin"},
		{App: "cpanel", Service: "cpanel", LogPath: "/usr/local/cpanel/logs/login_log", Format: "cpanel"},
		{App: "plesk", Service: "plesk", LogPath: "/var/log/plesk/panel.log", Format: "plesk"},
		{App: "cyberpanel", Service: "cyberpanel", LogPath: "/home/cyberpanel/error-logs.txt", Format: "cyberpanel"},
		{App: "webmin", Service: "webmin", LogPath: "/var/webmin/miniserv.log", Format: "syslog"},
		{App: "hestiacp", Service: "hestiacp", LogPath: "/var/log/hestia/auth.log", Format: "syslog"},
		{App: "aapanel", Service: "aapanel", LogPath: "/www/wwwlogs/request.log", Format: "combined"},
		// Databases
		{App: "mariadb", Service: "mysql", LogPath: "/var/log/mariadb/mariadb.log", Format: "mysql"},
		{App: "mysql", Service: "mysql", LogPath: "/var/log/mysql/error.log", Format: "mysql"},
		{App: "postgresql", Service: "postgres", LogPath: "/var/log/postgresql/postgresql.log", Format: "postgres"},
		// Kubernetes
		{App: "kubernetes", Service: "k8s_json", LogPath: "/var/log/containers", Format: "k8s_json"},
	}

	var out []AppSource
	for _, c := range candidates {
		if p.Exists(c.LogPath) {
			out = append(out, c)
		}
	}
	return out
}

func discoverWindowsApps(p FSProbe) []AppSource {
	sources := []AppSource{
		{App: "windows_security", Service: "rdp_smb_ad", LogPath: "Security", Format: "eventlog_xml"},
		{App: "windows_rdp", Service: "rdp", LogPath: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", Format: "eventlog_xml"},
	}
	if p.Exists(`C:\inetpub\logs\LogFiles`) {
		sources = append(sources, AppSource{App: "iis", Service: "httpd", LogPath: `C:\inetpub\logs\LogFiles`, Format: "iis_w3c"})
	}
	return sources
}
