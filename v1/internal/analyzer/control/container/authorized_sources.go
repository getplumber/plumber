package container

import "github.com/getplumber/plumber/v1/internal/image"

type AuthorizedSourcesSettings struct {
	TrustedURLs                  []string `json:"trusted_urls"`
	TrustDockerHubOfficialImages bool     `json:"trust_docker_hub_official_images"`
}

type authorizedSourcesInput struct {
	Images []sourcedImage            `json:"images"`
	Config AuthorizedSourcesSettings `json:"config"`
}

type sourcedImage struct {
	Image

	Source   string `json:"source"`
	Official bool   `json:"official"`
}

func AuthorizedSourcesInput(images []Image, s AuthorizedSourcesSettings) any {
	in := authorizedSourcesInput{
		Images: []sourcedImage{},
		Config: AuthorizedSourcesSettings{
			TrustedURLs:                  append([]string{}, s.TrustedURLs...),
			TrustDockerHubOfficialImages: s.TrustDockerHubOfficialImages,
		},
	}
	for _, img := range images {
		sourced := sourcedImage{Image: img}
		if img.Resolved {
			sourced.Source, sourced.Official = image.Source(img.Ref)
		}
		in.Images = append(in.Images, sourced)
	}
	return in
}
