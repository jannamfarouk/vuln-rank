const VT = "nmap -sV -p 80,443 TARGET";

export const NIKTO_EXAMPLE =
  "+ Target IP: 192.168.1.10\n+ Server: Apache/2.4.29\n+ Allowed HTTP Methods: GET, POST, HEAD, OPTIONS, TRACE\n+ /server-status page is accessible\n+ Directory indexing found: /images/\n+ Using weak SSL/TLS versions\n+ X-Frame-Options header is not present\n+ Strict-Transport-Security not defined";

export const SAMPLE = [
  { name: "EternalBlue (SMBv1 remote code execution)", id: "CVE-2017-0144", host: "192.168.1.20", svc: "SMB", port: 445, cvss: 8.1, crit: 1.2, expo: 1, expl: true, fix: "Apply MS17-010 and disable SMBv1.", verify: "nmap -p 445 --script smb-vuln-ms17-010 TARGET" },
  { name: "Heartbleed (OpenSSL memory disclosure)", id: "CVE-2014-0160", host: "192.168.1.30", svc: "HTTPS", port: 443, cvss: 7.5, crit: 1.2, expo: 1.25, expl: true, fix: "Update OpenSSL and replace certificates.", verify: "nmap -p 443 --script ssl-heartbleed TARGET" },
  { name: "Shellshock (bash via CGI)", id: "CVE-2014-6271", host: "192.168.1.10", svc: "HTTP", port: 80, cvss: 9.8, crit: 1, expo: 1.25, expl: true, fix: "Update bash; remove CGI scripts that call it.", verify: "nmap -p 80 --script http-shellshock TARGET" },
  { name: "Apache 2.4.49 path traversal and RCE", id: "CVE-2021-41773", host: "192.168.1.10", svc: "HTTP", port: 80, cvss: 9.8, crit: 1, expo: 1.25, expl: true, fix: "Upgrade Apache to 2.4.51 or later.", verify: "nmap -sV -p 80 TARGET" },
  { name: "XSS in phpGreetCards 3.7", id: "N/A", host: "192.168.1.40", svc: "HTTP", port: 80, cvss: 6.1, crit: 0.8, expo: 1.25, expl: false, fix: "Validate input and encode output.", verify: "Manual test in lab browser." },
  { name: "Apache 2.4.x denial of service", id: "N/A", host: "192.168.1.10", svc: "HTTP", port: 80, cvss: 7.5, crit: 1, expo: 1, expl: false, fix: "Patch Apache and rate-limit requests.", verify: VT },
];

const N = "Network service";
const W = "Web application";
const T = "TLS / crypto";
const P = "Privilege escalation";

// [id, name, service, port, cvss, exploit, category, fix, verify]
export const LIB = [
  ["CVE-2017-0144", "EternalBlue (SMBv1 remote code execution)", "SMB", 445, 8.1, true, N, "Apply MS17-010 and disable SMBv1.", "nmap -p 445 --script smb-vuln-ms17-010 TARGET"],
  ["CVE-2019-0708", "BlueKeep (RDP remote code execution)", "RDP", 3389, 9.8, true, N, "Apply the May 2019 patches, enable NLA, do not expose RDP.", "nmap -sV -p 3389 TARGET"],
  ["CVE-2020-1472", "Zerologon (Netlogon privilege escalation)", "Netlogon", 445, 10, true, N, "Install the August 2020 updates and enforce secure RPC.", "nmap -sV -p 445 TARGET"],
  ["CVE-2021-34527", "PrintNightmare (Print Spooler RCE)", "Print Spooler", 445, 8.8, true, N, "Patch, and disable the Print Spooler on servers that do not print.", "nmap -sV -p 445 TARGET"],
  ["CVE-2011-2523", "vsftpd 2.3.4 backdoor", "FTP", 21, 9.8, true, N, "Upgrade vsftpd and verify the package source.", "nmap -p 21 --script ftp-vsftpd-backdoor TARGET"],
  ["CVE-2018-15473", "OpenSSH username enumeration", "SSH", 22, 5.3, true, N, "Upgrade OpenSSH to 7.7 or later.", "nmap -sV -p 22 TARGET"],
  ["CVE-2014-6271", "Shellshock (bash command injection via CGI)", "HTTP", 80, 9.8, true, W, "Update bash and remove CGI scripts that call it.", "nmap -p 80 --script http-shellshock TARGET"],
  ["CVE-2021-41773", "Apache 2.4.49 path traversal", "HTTP", 80, 7.5, true, W, "Upgrade Apache to 2.4.51 or later. With CGI enabled this becomes RCE.", "nmap -sV -p 80 TARGET"],
  ["CVE-2021-42013", "Apache 2.4.50 path traversal and RCE", "HTTP", 80, 9.8, true, W, "Upgrade Apache to 2.4.51 or later.", "nmap -sV -p 80 TARGET"],
  ["CVE-2021-44228", "Log4Shell (Log4j JNDI remote code execution)", "Java app", 8080, 10, true, W, "Upgrade Log4j to 2.17.1 or later and remove JndiLookup.", "nmap -sV -p 8080 TARGET"],
  ["CVE-2022-22965", "Spring4Shell (Spring Framework RCE)", "Java app", 8080, 9.8, true, W, "Upgrade Spring Framework to 5.3.18 or 5.2.20 or later.", "nmap -sV -p 8080 TARGET"],
  ["CVE-2017-5638", "Apache Struts 2 Jakarta multipart RCE", "Java app", 8080, 10, true, W, "Upgrade Struts to 2.3.32 or 2.5.10.1 or later.", "nmap -sV -p 8080 TARGET"],
  ["CVE-2012-1823", "PHP-CGI argument injection", "HTTP", 80, 7.5, true, W, "Upgrade PHP (5.3.12, 5.4.2 or later) or stop using CGI mode.", 'curl -i "http://TARGET/index.php?-s"'],
  ["CWE-89", "SQL injection (typical score)", "HTTP", 80, 9.8, false, W, "Use parameterized queries and least-privilege database accounts.", 'sqlmap -u "http://TARGET/page?id=1" --batch'],
  ["CWE-79", "Cross-site scripting (typical score)", "HTTP", 80, 6.1, false, W, "Validate input and encode output. Add a Content-Security-Policy.", "Test the reported parameter manually in a lab browser."],
  ["CWE-548", "Directory indexing enabled (typical score)", "HTTP", 80, 5.3, false, W, "Disable directory listing (Options -Indexes).", "curl -i http://TARGET/images/"],
  ["CVE-2014-0160", "Heartbleed (OpenSSL memory disclosure)", "HTTPS", 443, 7.5, true, T, "Update OpenSSL, then replace certificates and private keys.", "nmap -p 443 --script ssl-heartbleed TARGET"],
  ["CVE-2014-3566", "POODLE (SSLv3 downgrade)", "HTTPS", 443, 3.4, false, T, "Disable SSLv3.", "nmap -p 443 --script ssl-poodle TARGET"],
  ["CVE-2016-2183", "SWEET32 (3DES birthday attack)", "HTTPS", 443, 7.5, false, T, "Disable 3DES and other 64-bit block ciphers.", "nmap -p 443 --script ssl-enum-ciphers TARGET"],
  ["CVE-2016-5195", "Dirty COW (Linux kernel race condition)", "Local", "", 7, true, P, "Update the Linux kernel.", "uname -r"],
  ["CVE-2021-3156", "Baron Samedit (sudo heap overflow)", "Local", "", 7.8, true, P, "Upgrade sudo to 1.9.5p2 or later.", "sudo --version"],
  ["CVE-2022-0847", "Dirty Pipe (Linux kernel)", "Local", "", 7.8, true, P, "Update to kernel 5.16.11, 5.15.25, 5.10.102 or later.", "uname -r"],
];

export const STEPS = {
  Discover: ["Find live hosts on the network.", "nmap -sn 192.168.1.0/24"],
  Enumerate: ["Identify open ports, services and versions on a live host.", "nmap -sV -p- TARGET"],
  Scan: ["Scan the web server for known issues, then paste the lines starting with + into the Nikto import.", "nikto -h http://TARGET -o scan.txt"],
  Analyze: ["Verify findings with Nmap NSE and check for public exploits. Then record the result in each finding.", "nmap --script vuln TARGET\nsearchsploit apache 2.4.49"],
  Prioritize: ["Rank findings by CVSS, asset criticality, exposure and exploit availability. This is what the dashboard does."],
};
