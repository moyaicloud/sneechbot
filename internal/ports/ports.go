// Package ports names well-known TCP/UDP ports, so a list of ports a scanner
// tried reads as what it was looking for ("3389/rdp", "6379/redis").
package ports

import "strconv"

var services = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http",
	110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios", 139: "netbios",
	143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
	502: "modbus", 554: "rtsp", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s",
	1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 1900: "ssdp",
	2049: "nfs", 2375: "docker", 2376: "docker", 2379: "etcd", 3128: "proxy", 3306: "mysql",
	3389: "rdp", 4369: "epmd", 5060: "sip", 5432: "postgres", 5555: "adb", 5601: "kibana",
	5672: "amqp", 5900: "vnc", 5901: "vnc", 5985: "winrm", 5986: "winrm", 6379: "redis",
	6443: "kubernetes", 7547: "tr-069", 8000: "http-alt", 8080: "http-alt", 8081: "http-alt",
	8088: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
	9100: "printer", 9200: "elasticsearch", 10250: "kubelet", 11211: "memcached",
	27017: "mongodb", 37215: "huawei-upnp", 50000: "sap",
}

// Service returns the usual service on port, or "".
func Service(port int) string { return services[port] }

// Label returns "3389/rdp" for a well-known port and "24521" otherwise.
func Label(port int) string {
	if s := services[port]; s != "" {
		return strconv.Itoa(port) + "/" + s
	}
	return strconv.Itoa(port)
}
