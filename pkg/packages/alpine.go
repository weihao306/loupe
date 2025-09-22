package packages

import (
	"context"
	"strings"
)

func (s *Packages) getAlpinePacks(ctx context.Context, dpkg string) error {
	packs := strings.SplitSeq(dpkg, "\n\n")
	for pack := range packs {
		if len(pack) < 1 {
			continue
		}
		p := &Package{}
		packLine := strings.Split(pack, "\n")
		for _, line := range packLine {
			index := strings.Index(line, ":")
			if index > -1 {
				values := strings.Split(line, ":")
				values[1] = strings.TrimSpace(values[1])
				switch values[0] {
				// For alpine linux
				case "P":
					p.Name = values[1]
				case "V":
					p.Version = values[1]
				case "A":
					p.Architecture = values[1]
				default:
					// ignore
				}
			}
		}
		s.Packs = append(s.Packs, p)
	}
	return nil
}
