package app

type PackagesRequest struct {
	InputTarFile string
	ReportFormat string
}

type PackagesService struct {
}

func NewPackagesService() *PackagesService {
	return &PackagesService{}
}

func (s *PackagesService) Run(req *PackagesRequest) error {

	return nil
}
