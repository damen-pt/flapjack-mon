package audit

import "strconv"

// typeNames maps the record type numbers the kernel log uses ("type=1300")
// to the names auditd writes. Unknown numbers become "UNKNOWN[n]", as
// ausearch prints them.
var typeNames = map[int]string{
	1006: "LOGIN",
	1100: "USER_AUTH", 1101: "USER_ACCT", 1102: "USER_MGMT", 1103: "CRED_ACQ", 1104: "CRED_DISP",
	1105: "USER_START", 1106: "USER_END", 1107: "USER_AVC", 1108: "USER_CHAUTHTOK", 1109: "USER_ERR",
	1110: "CRED_REFR", 1111: "USYS_CONFIG", 1112: "USER_LOGIN", 1113: "USER_LOGOUT", 1114: "ADD_USER",
	1115: "DEL_USER", 1116: "ADD_GROUP", 1117: "DEL_GROUP", 1123: "USER_CMD", 1124: "USER_TTY",
	1130: "SERVICE_START", 1131: "SERVICE_STOP",
	1300: "SYSCALL", 1302: "PATH", 1303: "IPC", 1304: "SOCKETCALL", 1305: "CONFIG_CHANGE",
	1306: "SOCKADDR", 1307: "CWD", 1309: "EXECVE", 1311: "IPC_SET_PERM", 1318: "FD_PAIR",
	1320: "EOE", 1321: "BPRM_FCAPS", 1322: "CAPSET", 1323: "MMAP", 1324: "NETFILTER_PKT",
	1325: "NETFILTER_CFG", 1326: "SECCOMP", 1327: "PROCTITLE", 1328: "FEATURE_CHANGE",
	1329: "REPLACE", 1330: "KERN_MODULE", 1331: "FANOTIFY", 1332: "TIME_INJOFFSET",
	1333: "TIME_ADJNTPVAL", 1334: "BPF", 1335: "EVENT_LISTENER", 1336: "URINGOP", 1337: "OPENAT2",
	1400: "AVC", 1401: "SELINUX_ERR", 1402: "AVC_PATH", 1403: "MAC_POLICY_LOAD", 1404: "MAC_STATUS",
	1405: "MAC_CONFIG_CHANGE", 1415: "MAC_UNLBL_STCADD",
	1700: "ANOM_PROMISCUOUS", 1701: "ANOM_ABEND", 1702: "ANOM_LINK", 1703: "ANOM_CREAT",
}

// typeName returns a record type's name, given its name or number.
func typeName(t string) string {
	n, err := strconv.Atoi(t)
	if err != nil {
		return t
	}
	if name, ok := typeNames[n]; ok {
		return name
	}
	return "UNKNOWN[" + t + "]"
}

// Syscalls worth naming, by architecture. RAW-format logs carry only the
// number; anything not listed stays a number.
var syscalls = map[string]map[int]string{
	"c000003e": { // x86_64
		2: "open", 9: "mmap", 10: "mprotect", 16: "ioctl", 21: "access", 41: "socket", 42: "connect",
		43: "accept", 49: "bind", 50: "listen", 56: "clone", 57: "fork", 58: "vfork", 59: "execve",
		62: "kill", 76: "truncate", 77: "ftruncate", 82: "rename", 83: "mkdir", 84: "rmdir", 85: "creat",
		86: "link", 87: "unlink", 88: "symlink", 90: "chmod", 91: "fchmod", 92: "chown", 93: "fchown",
		94: "lchown", 101: "ptrace", 105: "setuid", 106: "setgid", 113: "setreuid", 114: "setregid",
		117: "setresuid", 119: "setresgid", 155: "pivot_root", 159: "adjtimex", 161: "chroot",
		164: "settimeofday", 165: "mount", 166: "umount2", 169: "reboot", 175: "init_module",
		176: "delete_module", 188: "setxattr", 189: "lsetxattr", 190: "fsetxattr", 197: "removexattr",
		198: "lremovexattr", 199: "fremovexattr", 227: "clock_settime", 257: "openat", 258: "mkdirat",
		260: "fchownat", 263: "unlinkat", 264: "renameat", 265: "linkat", 266: "symlinkat",
		268: "fchmodat", 272: "unshare", 288: "accept4", 298: "perf_event_open", 308: "setns",
		310: "process_vm_readv", 311: "process_vm_writev", 313: "finit_module", 316: "renameat2",
		317: "seccomp", 321: "bpf", 322: "execveat", 425: "io_uring_setup", 434: "pidfd_open",
		435: "clone3", 437: "openat2", 439: "faccessat2", 452: "fchmodat2",
	},
	"c00000b7": { // aarch64 (the generic syscall table)
		5: "setxattr", 6: "lsetxattr", 7: "fsetxattr", 14: "removexattr", 15: "lremovexattr",
		16: "fremovexattr", 29: "ioctl", 34: "mkdirat", 35: "unlinkat", 36: "symlinkat", 37: "linkat",
		38: "renameat", 39: "umount2", 40: "mount", 41: "pivot_root", 45: "truncate", 46: "ftruncate",
		48: "faccessat", 51: "chroot", 52: "fchmod", 53: "fchmodat", 54: "fchownat", 55: "fchown",
		56: "openat", 97: "unshare", 105: "init_module", 106: "delete_module", 112: "clock_settime",
		117: "ptrace", 129: "kill", 142: "reboot", 143: "setregid", 144: "setgid", 145: "setreuid",
		146: "setuid", 147: "setresuid", 149: "setresgid", 170: "settimeofday", 171: "adjtimex",
		198: "socket", 200: "bind", 201: "listen", 202: "accept", 203: "connect", 220: "clone",
		221: "execve", 222: "mmap", 226: "mprotect", 241: "perf_event_open", 242: "accept4",
		268: "setns", 270: "process_vm_readv", 271: "process_vm_writev", 273: "finit_module",
		276: "renameat2", 277: "seccomp", 280: "bpf", 281: "execveat", 425: "io_uring_setup",
		434: "pidfd_open", 435: "clone3", 437: "openat2", 439: "faccessat2", 452: "fchmodat2",
	},
}

func syscallName(arch, num string) string {
	n, err := strconv.Atoi(num)
	if err != nil {
		return num
	}
	if name, ok := syscalls[arch][n]; ok {
		return name
	}
	return num
}
