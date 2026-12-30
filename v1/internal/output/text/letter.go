package text

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/grade"
)

func letterOf(g grade.Grade) []string {
	letter := map[grade.Grade]string{
		grade.A: `
 █████╗ 
██╔══██╗
███████║
██╔══██║
██║  ██║
╚═╝  ╚═╝`,
		grade.B: `
██████╗ 
██╔══██╗
██████╔╝
██╔══██╗
██████╔╝
╚═════╝ `,
		grade.C: `
 ██████╗
██╔════╝
██║     
██║     
╚██████╗
 ╚═════╝`,
		grade.D: `
██████╗ 
██╔══██╗
██║  ██║
██║  ██║
██████╔╝
╚═════╝ `,
		grade.E: `
███████╗
██╔════╝
█████╗  
██╔══╝  
███████╗
╚══════╝`,
	}[g]
	return strings.Split(strings.TrimPrefix(letter, "\n"), "\n")
}
