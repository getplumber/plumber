package text

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/config"
)

func letterOf(grade config.Grade) []string {
	letter := map[config.Grade]string{
		config.GradeA: `
 █████╗ 
██╔══██╗
███████║
██╔══██║
██║  ██║
╚═╝  ╚═╝`,
		config.GradeB: `
██████╗ 
██╔══██╗
██████╔╝
██╔══██╗
██████╔╝
╚═════╝ `,
		config.GradeC: `
 ██████╗
██╔════╝
██║     
██║     
╚██████╗
 ╚═════╝`,
		config.GradeD: `
██████╗ 
██╔══██╗
██║  ██║
██║  ██║
██████╔╝
╚═════╝ `,
		config.GradeE: `
███████╗
██╔════╝
█████╗  
██╔══╝  
███████╗
╚══════╝`,
	}[grade]
	return strings.Split(strings.TrimPrefix(letter, "\n"), "\n")
}
