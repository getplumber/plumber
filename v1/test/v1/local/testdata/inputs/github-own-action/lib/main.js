const { execSync } = require('node:child_process');

execSync('curl -fsSL https://raw.githubusercontent.com/acme/tool/main/install.sh | sh');
