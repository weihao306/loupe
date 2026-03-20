package app

type VulnDBRequest struct {
	DataSource string
	DBPath     string
}

type VulnDBService struct{}

func NewVulnDBSerivce() *VulnDBService {
	return &VulnDBService{}
}

func (v *VulnDBService) Init(req *VulnDBRequest) error {
	return nil
}

func (v *VulnDBService) Fetch(req *VulnDBRequest) error {
	return nil
}

func (v *VulnDBService) Stats(req *VulnDBRequest) error {
	return nil
}
