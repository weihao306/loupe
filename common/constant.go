package common

const (
	ReportFormatJSON  = "json"
	ReportFormatTable = "table"
)

const (
	ImageSourceTypeTar        = "tar"
	ImageSourceTypeDocker     = "docker"
	ImageSourceTypeContainerd = "containerd"
)

const (
	OSGeneric = "generic" // 通用的系统标识，用于不区分系统的数据来源
	OSAlpine  = "alpine"
	OSDebian  = "debian"
	OSUbuntu  = "ubuntu"
	OSRedhat  = "rhel"      // Red Hat Enterprise Linux
	OSCentOS  = "centos"    // CentOS / CentOS Stream
	OSRocky   = "rocky"     // Rocky Linux
	OSAlma    = "almalinux" // AlmaLinux
)

const (
	CmdScan = "scan"
	CmdPkg  = "package"
)

const (
	VulnSourceAlpine = "alpine"
	VulnSourceNVD    = "nvd"
	VulnSourceOSV    = "osv"
	VulnSourceDebian = "debian"
	VulnSourceUbuntu = "ubuntu"
)
