## [0.7.40](https://github.com/getplumber/plumber/compare/v0.7.39...v0.7.40) (2026-12-22)


### 🐛 Bug Fixes

* **github:** follow a checkout ref through step and job outputs ([#755](https://github.com/getplumber/plumber/issues/755)) ([160897a](https://github.com/getplumber/plumber/commit/160897ad365b6aeb813af909fc838d6128de5c63))

## [0.7.39](https://github.com/getplumber/plumber/compare/v0.7.38...v0.7.39) (2026-12-18)


### 🐛 Bug Fixes

* **github:** the eight High fixes from the 17/12 outreach list ([#742](https://github.com/getplumber/plumber/issues/742)) ([48d7d58](https://github.com/getplumber/plumber/commit/48d7d58ccbbfbcf49badd7c30a2be96c9f9738a0)), closes [#390](https://github.com/getplumber/plumber/issues/390) [#624](https://github.com/getplumber/plumber/issues/624) [#640](https://github.com/getplumber/plumber/issues/640) [#658](https://github.com/getplumber/plumber/issues/658) [#699](https://github.com/getplumber/plumber/issues/699) [#700](https://github.com/getplumber/plumber/issues/700) [#701](https://github.com/getplumber/plumber/issues/701) [#707](https://github.com/getplumber/plumber/issues/707) [#390](https://github.com/getplumber/plumber/issues/390) [#624](https://github.com/getplumber/plumber/issues/624) [#640](https://github.com/getplumber/plumber/issues/640) [#658](https://github.com/getplumber/plumber/issues/658) [#699](https://github.com/getplumber/plumber/issues/699) [#700](https://github.com/getplumber/plumber/issues/700) [#701](https://github.com/getplumber/plumber/issues/701) [#707](https://github.com/getplumber/plumber/issues/707)

## [0.7.38](https://github.com/getplumber/plumber/compare/v0.7.37...v0.7.38) (2026-12-15)


### 🔧 Chores

* **deps:** golang.org/x/net 0.64.0 for the IDNA advisory GO-2026-7051 ([#717](https://github.com/getplumber/plumber/issues/717)) ([95baa8b](https://github.com/getplumber/plumber/commit/95baa8b755da7f090b03b81728c30ec0a4b401db))


### ✅ Tests

* **policies:** a security job stopped through its template raises ISSUE-410 ([#710](https://github.com/getplumber/plumber/issues/710)) ([abef1bf](https://github.com/getplumber/plumber/commit/abef1bfd44ed6357548c0b15123eedffc62f0fee))

## [0.7.37](https://github.com/getplumber/plumber/compare/v0.7.36...v0.7.37) (2026-12-10)


### 🐛 Bug Fixes

* **gitlab:** hidden template jobs are no longer analyzed as jobs ([#706](https://github.com/getplumber/plumber/issues/706)) ([8d00a39](https://github.com/getplumber/plumber/commit/8d00a3975cc5b9c56a3bdae2e51ab45153387001))

## [0.7.36](https://github.com/getplumber/plumber/compare/v0.7.35...v0.7.36) (2026-12-10)


### 🔧 Chores

* **deps:** bump the go-dependencies group across 1 directory with 11 updates ([#684](https://github.com/getplumber/plumber/issues/684)) ([455e1f9](https://github.com/getplumber/plumber/commit/455e1f9a600417e555f50ae82469be97903e165b))

## [0.7.35](https://github.com/getplumber/plumber/compare/v0.7.34...v0.7.35) (2026-12-10)


### ✨ Features

* **output:** add JUnit XML output for GitLab test reports ([#661](https://github.com/getplumber/plumber/issues/661)) ([b0cc7c6](https://github.com/getplumber/plumber/commit/b0cc7c69470b1df869543c8dd14dd4c8f728f25e)), closes [#127](https://github.com/getplumber/plumber/issues/127)

## [0.7.34](https://github.com/getplumber/plumber/compare/v0.7.33...v0.7.34) (2026-12-10)


### ✨ Features

* **capability:** provider recognizer fields, secrets_access built-in and runner labels as written ([#687](https://github.com/getplumber/plumber/issues/687)) ([28ca1b5](https://github.com/getplumber/plumber/commit/28ca1b50e1f9bc846fbb46a6c46536a0e38cc34c)), closes [#680](https://github.com/getplumber/plumber/issues/680) [#688](https://github.com/getplumber/plumber/issues/688) [#680](https://github.com/getplumber/plumber/issues/680) [#680](https://github.com/getplumber/plumber/issues/680)


### 👷 CI/CD

* check mise against GitHub and fail when Scorecard rejects results ([#704](https://github.com/getplumber/plumber/issues/704)) ([154e92b](https://github.com/getplumber/plumber/commit/154e92bc585189168660bb299facca7ccd189c6b))

## [0.7.33](https://github.com/getplumber/plumber/compare/v0.7.32...v0.7.33) (2026-12-10)


### 🔧 Chores

* **ci:** bump the github-actions group across 1 directory with 9 updates ([#693](https://github.com/getplumber/plumber/issues/693)) ([fbf26cf](https://github.com/getplumber/plumber/commit/fbf26cf2058ee300ecdfd51a29ffea917088bea9))

## [0.7.32](https://github.com/getplumber/plumber/compare/v0.7.31...v0.7.32) (2026-12-10)


### 🐛 Bug Fixes

* **policies:** match GitHub action owner/repo case-insensitively ([#635](https://github.com/getplumber/plumber/issues/635)) ([49c6800](https://github.com/getplumber/plumber/commit/49c6800f23c53d7473398dbd3675fbd747f37d0b))

## [0.7.31](https://github.com/getplumber/plumber/compare/v0.7.30...v0.7.31) (2026-12-09)


### ✨ Features

* **github:** lower pull_request_target findings when an Actions policy blocks the trigger ([#683](https://github.com/getplumber/plumber/issues/683)) ([8e7da00](https://github.com/getplumber/plumber/commit/8e7da003e5b903ab2035ef473378f6c1b96c2488)), closes [#558](https://github.com/getplumber/plumber/issues/558)


### 🐛 Bug Fixes

* **control:** a finding from an unauthorized source stays High however its reference is pinned ([#650](https://github.com/getplumber/plumber/issues/650)) ([461d4b5](https://github.com/getplumber/plumber/commit/461d4b56afc442f775d3144b914b0764171f55f0)), closes [#627](https://github.com/getplumber/plumber/issues/627)
* **control:** point the ISSUE-510 GitHub remediation to Settings > Rulesets ([#690](https://github.com/getplumber/plumber/issues/690)) ([ffec7a0](https://github.com/getplumber/plumber/commit/ffec7a0e12e9b4a17e01ff1e79552edaf1583f6f)), closes [#689](https://github.com/getplumber/plumber/issues/689)

## [0.7.30](https://github.com/getplumber/plumber/compare/v0.7.29...v0.7.30) (2026-12-09)


### 🐛 Bug Fixes

* **analysis:** keep 64-char SHA-256 commit IDs in headCommitSha ([#691](https://github.com/getplumber/plumber/issues/691)) ([f5c5d7e](https://github.com/getplumber/plumber/commit/f5c5d7ed9f242214bca658db79ec9c06c59591a0)), closes [#672](https://github.com/getplumber/plumber/issues/672)


### 📚 Documentation

* **readme:** add bat, Espressif, PlantUML and codecentric to the adopters row ([#696](https://github.com/getplumber/plumber/issues/696)) ([1f2994f](https://github.com/getplumber/plumber/commit/1f2994f8fac406e102eb1ed6183a3dd4d4aedae8)), closes [sharkdp/bat#3882](https://github.com/sharkdp/bat/issues/3882) [espressif/arduino-esp32#13115](https://github.com/espressif/arduino-esp32/issues/13115) [plantuml/plantuml#3057](https://github.com/plantuml/plantuml/issues/3057) [codecentric/spring-boot-admin#5945](https://github.com/codecentric/spring-boot-admin/issues/5945)

## [0.7.29](https://github.com/getplumber/plumber/compare/v0.7.28...v0.7.29) (2026-12-07)


### ✨ Features

* **platform:** tagMustBeProtected reads the tag_protection snapshot lane in platform mode ([#692](https://github.com/getplumber/plumber/issues/692)) ([75716ee](https://github.com/getplumber/plumber/commit/75716ee199c854a957481107436ee9f1d20bf952))

## [0.7.28](https://github.com/getplumber/plumber/compare/v0.7.27...v0.7.28) (2026-12-04)


### 🐛 Bug Fixes

* **control:** ship mise-en-place disabled in the default config ([#685](https://github.com/getplumber/plumber/issues/685)) ([2a86723](https://github.com/getplumber/plumber/commit/2a86723d4e314888a2f5afb01426baae4066e1c3)), closes [#254](https://github.com/getplumber/plumber/issues/254)

## [0.7.27](https://github.com/getplumber/plumber/compare/v0.7.26...v0.7.27) (2026-12-03)


### ✨ Features

* **control:** mise-en-place control: lockfile, versions, sources and tasks checks, local and remote (ISSUE-1001 to ISSUE-1019) ([#665](https://github.com/getplumber/plumber/issues/665)) ([4070b97](https://github.com/getplumber/plumber/commit/4070b97b4d8db9998e3fcf2696443456ca7d34c4)), closes [#254](https://github.com/getplumber/plumber/issues/254) [#678](https://github.com/getplumber/plumber/issues/678) [#668](https://github.com/getplumber/plumber/issues/668)

## [0.7.26](https://github.com/getplumber/plumber/compare/v0.7.25...v0.7.26) (2026-12-03)


### ✨ Features

* **control:** pipelines-must-succeed and all-threads-resolved merge gates on the merge settings control ([#677](https://github.com/getplumber/plumber/issues/677)) ([daa20a9](https://github.com/getplumber/plumber/commit/daa20a9c19b04c6a637943b9fe20f0a8d8dd9a54))

## [0.7.25](https://github.com/getplumber/plumber/compare/v0.7.24...v0.7.25) (2026-12-03)


### ✨ Features

* **control:** project member quota control (ISSUE-507) ([#504](https://github.com/getplumber/plumber/issues/504)) ([a031f89](https://github.com/getplumber/plumber/commit/a031f898135c7da110529abef394b6460d490d53))


### 📚 Documentation

* **readme:** open-source scanner description, Agent line and the scanner vs agent table ([#674](https://github.com/getplumber/plumber/issues/674)) ([95b78ab](https://github.com/getplumber/plumber/commit/95b78ab1e3b05f6b51fb8427c6f18411ea7e7947))

## [0.7.24](https://github.com/getplumber/plumber/compare/v0.7.23...v0.7.24) (2026-11-30)


### ✨ Features

* **control:** tag patterns must be protected (tagMustBeProtected, ISSUE-510) ([#581](https://github.com/getplumber/plumber/issues/581)) ([e2b13ab](https://github.com/getplumber/plumber/commit/e2b13ab7ce2014744ac381752c661f7309d30707)), closes [#398](https://github.com/getplumber/plumber/issues/398)
* **github:** send fewer GitHub requests and read GitHub through GraphQL ([#649](https://github.com/getplumber/plumber/issues/649)) ([53c5406](https://github.com/getplumber/plumber/commit/53c540633738463f41437ef117752243861fd79e)), closes [#618](https://github.com/getplumber/plumber/issues/618) [#637](https://github.com/getplumber/plumber/issues/637) [#618](https://github.com/getplumber/plumber/issues/618)


### 🐛 Bug Fixes

* **github:** match trusted owner lists without regard to case ([#629](https://github.com/getplumber/plumber/issues/629)) ([4160592](https://github.com/getplumber/plumber/commit/41605927d9b0529683acf995206816f518e32113)), closes [#623](https://github.com/getplumber/plumber/issues/623)


### 🔧 Chores

* code owners only on the action lockfile, owned by the cli team ([#656](https://github.com/getplumber/plumber/issues/656)) ([80c4d31](https://github.com/getplumber/plumber/commit/80c4d31e3c88c2abaea35b02d3fd6e984d24d3f9))


### 📚 Documentation

* explain the release process ([#601](https://github.com/getplumber/plumber/issues/601)) ([67557b9](https://github.com/getplumber/plumber/commit/67557b9eb0bb1410230b76ddc99be7f9aafd7279))
* **readme:** add InvokeAI and Clash Nyanpasu to the adopters row ([#613](https://github.com/getplumber/plumber/issues/613)) ([798fd9f](https://github.com/getplumber/plumber/commit/798fd9f14d3daf22bb8ac8f3f2ea4f5c1cb5172a)), closes [invoke-ai/InvokeAI#9944](https://github.com/invoke-ai/InvokeAI/issues/9944) [#10109](https://github.com/getplumber/plumber/issues/10109) [libnyanpasu/clash-nyanpasu#6286](https://github.com/libnyanpasu/clash-nyanpasu/issues/6286) [#6323](https://github.com/getplumber/plumber/issues/6323) [#6324](https://github.com/getplumber/plumber/issues/6324)


### 👷 CI/CD

* keep the corpus under -race, lint through golangci-lint-action, harden the scan gate ([f7960e6](https://github.com/getplumber/plumber/commit/f7960e6f75be9cbe64c209ceb7dda6a1e9e17757))
* run the corpus without the race detector, cache golangci-lint, scan the image only when it changed ([d69f9ac](https://github.com/getplumber/plumber/commit/d69f9ac84006bf71621a53f76d21c9ecd03c11c6))
* trust golangci-lint-action in the Plumber action allowlist ([3d71094](https://github.com/getplumber/plumber/commit/3d71094fdf5a962c34b8c46cdeffc2d6bf169d59))

## [0.7.23](https://github.com/getplumber/plumber/compare/v0.7.22...v0.7.23) (2026-11-07)


### ✨ Features

* **platform:** the banner names the snapshot lanes carried from an earlier pass ([fa02563](https://github.com/getplumber/plumber/commit/fa02563f58ff31ea559f99ad49f8930378a96cf3))


### ✅ Tests

* **platform:** the carried-lanes order test feeds the lanes out of order ([a521840](https://github.com/getplumber/plumber/commit/a52184025e04bca12aea7fb1c1d3987c2617b68d))
* **platform:** the carried-lanes test puts the oldest pass on the last lane ([ae251b7](https://github.com/getplumber/plumber/commit/ae251b7060d63418fce4a54efb7726e4ef8455c1))

## [0.7.22](https://github.com/getplumber/plumber/compare/v0.7.21...v0.7.22) (2026-11-06)


### 🐛 Bug Fixes

* **platform:** a merge request from a fork reports its configuration unavailable instead of invalid ([8a10aea](https://github.com/getplumber/plumber/commit/8a10aea0e850a2ec94a34e328b7965bb976ca360))


### 📚 Documentation

* **readme:** drop the signing subsection and the scoring sentence ([01466e1](https://github.com/getplumber/plumber/commit/01466e1fa3abdd5017e36d0bb24ad3958b6b13ca))


### ✅ Tests

* **cmd:** the fork reason joins the resolution through one tested function ([17aa1b4](https://github.com/getplumber/plumber/commit/17aa1b443095b14378d8847d50772ad4faec01fa))

## [0.7.21](https://github.com/getplumber/plumber/compare/v0.7.20...v0.7.21) (2026-11-05)


### 🐛 Bug Fixes

* **platform:** a merged results pipeline resolves its configuration at the source branch head ([1a8ee58](https://github.com/getplumber/plumber/commit/1a8ee584c05af0010a97ab18c597673dcdd15b1c))

## [0.7.20](https://github.com/getplumber/plumber/compare/v0.7.19...v0.7.20) (2026-11-05)


### 🐛 Bug Fixes

* **platform:** an INVALID merge from the resolve endpoint reports the git host's own errors ([3beb903](https://github.com/getplumber/plumber/commit/3beb9034e9138416ea7869c5af62456c29208c01))

## [0.7.19](https://github.com/getplumber/plumber/compare/v0.7.18...v0.7.19) (2026-11-05)


### 🐛 Bug Fixes

* **github:** a composite step a literal input turns off is not analyzed ([eab2f54](https://github.com/getplumber/plumber/commit/eab2f54432c15ae36c35888539a6a6b46120f899)), closes [#591](https://github.com/getplumber/plumber/issues/591)


### 📚 Documentation

* document the workflow lockfile and give it a code owner entry ([665cfc5](https://github.com/getplumber/plumber/commit/665cfc5a22e4290b6fdc297253b7e5e3c3625cfd))


### 👷 CI/CD

* lock workflow actions and verify the lockfile on PRs ([6c31fa3](https://github.com/getplumber/plumber/commit/6c31fa39ab9a2555a5ad5a4b0ec558315fbd7ea1))
* **score:** publish the Plumber Score with the released action, the source build no longer pushes ([c78b489](https://github.com/getplumber/plumber/commit/c78b4890d7094599c61283d818ab23c76d79cdf2))
* verify the workflow lockfile with gh-actions-lock v0.3.0 ([e11334e](https://github.com/getplumber/plumber/commit/e11334ec49b7b6ef0f64cd2280bae4b6d85d985e))
* verify the workflow lockfile with gh-actions-lock v0.4.0 ([247fced](https://github.com/getplumber/plumber/commit/247fced0138c734934d797fd61f42484b4c1f6b6))

## [0.7.18](https://github.com/getplumber/plumber/compare/v0.7.17...v0.7.18) (2026-11-02)


### ✨ Features

* **report:** cliVersion, configFileSha256 and the Actions run in the JSON report ([fdd8faf](https://github.com/getplumber/plumber/commit/fdd8faf3f9fae31c09bb4d9708bc40e12f2bc3a7))
* **score:** a keyless Sigstore signer for the score push on GitHub Actions ([f341aee](https://github.com/getplumber/plumber/commit/f341aeeb428663368ff6db148bfd348571924ed4))
* **score:** PLUMBER_SCORE_PAYLOAD_OUT writes the exact pushed bytes ([c93d1ce](https://github.com/getplumber/plumber/commit/c93d1ce6cd33c7ab3a49ac2b249d386b3e873d59))
* **score:** the score push carries the Sigstore bundle, a signing failure only warns ([9d5a738](https://github.com/getplumber/plumber/commit/9d5a738d84ae11803353d32ede929d185cbd133d))


### 📚 Documentation

* **score:** the signed score push, the provenance keys and PLUMBER_SCORE_PAYLOAD_OUT ([602acc3](https://github.com/getplumber/plumber/commit/602acc35ca8b2f646e220004f55e147015112273))

## [0.7.17](https://github.com/getplumber/plumber/compare/v0.7.16...v0.7.17) (2026-10-30)


### 🐛 Bug Fixes

* **cmd:** the SARIF names a nested finding's container in its message, never in a location outside the checkout ([5b53f2b](https://github.com/getplumber/plumber/commit/5b53f2b22df4c14fdf23cea4e00b3c525548bbc1))

## [0.7.16](https://github.com/getplumber/plumber/compare/v0.7.15...v0.7.16) (2026-10-28)


### ✨ Features

* **cmd:** the platform push carries the GitHub bill of materials ([a2bcd78](https://github.com/getplumber/plumber/commit/a2bcd7899e180000b6099578d87bd38a5f518728))


### 🐛 Bug Fixes

* **cmd:** no GitHub bill of materials when a workflow file does not parse ([a88ce02](https://github.com/getplumber/plumber/commit/a88ce02911c61d7f3038020febb94bde8ce9e631))

## [0.7.15](https://github.com/getplumber/plumber/compare/v0.7.14...v0.7.15) (2026-10-28)


### 🐛 Bug Fixes

* **configuration:** eight GitLab-shaped controls declare GitLab only, their GitHub bench entries go ([5c78ee5](https://github.com/getplumber/plumber/commit/5c78ee57bdf743115e2a9c6f0c64603c8f232159))

## [0.7.14](https://github.com/getplumber/plumber/compare/v0.7.13...v0.7.14) (2026-10-27)


### 🐛 Bug Fixes

* **release:** only file a remove/drop first word under Removed ([f16eafd](https://github.com/getplumber/plumber/commit/f16eafd3d8dfdd6a2d79f64008a5b04d0cdbf41f))


### 👷 CI/CD

* **release:** GitLab component notes only list what changed in the component ([2ebb420](https://github.com/getplumber/plumber/commit/2ebb4204b56d7d0304040b70ec757dcb72208eed)), closes [#569](https://github.com/getplumber/plumber/issues/569)

## [0.7.13](https://github.com/getplumber/plumber/compare/v0.7.12...v0.7.13) (2026-10-27)


### 🐛 Bug Fixes

* **control,github:** judge `uses: docker://` step images like container images ([c4a2e9a](https://github.com/getplumber/plumber/commit/c4a2e9ada476bb2916d95533e7c066c89014cda5)), closes [#571](https://github.com/getplumber/plumber/issues/571)
* **pbom:** a docker:// step is an image, not an action include ([124fae4](https://github.com/getplumber/plumber/commit/124fae42b3c829c565e7d3f0618308b5fb5dcaa6)), closes [#575](https://github.com/getplumber/plumber/issues/575) [#571](https://github.com/getplumber/plumber/issues/571) [#571](https://github.com/getplumber/plumber/issues/571)
* **pbom:** list the images of nested docker:// steps ([b7db988](https://github.com/getplumber/plumber/commit/b7db988e6748e5b742efa34cdb80335b157cdb5d)), closes [#575](https://github.com/getplumber/plumber/issues/575) [#571](https://github.com/getplumber/plumber/issues/571)

## [0.7.12](https://github.com/getplumber/plumber/compare/v0.7.11...v0.7.12) (2026-10-26)


### 🐛 Bug Fixes

* **github,policies:** point GitHub findings at the line that fired ([ad8f505](https://github.com/getplumber/plumber/commit/ad8f5054d31433c006519fed570365ea4097ab18)), closes [#572](https://github.com/getplumber/plumber/issues/572) [#573](https://github.com/getplumber/plumber/issues/573)
* **policies:** one line per identity, and the image line for ISSUE-101 ([d872c33](https://github.com/getplumber/plumber/commit/d872c3352d9bd6bb13298ce2b21493dbb619f107)), closes [#572](https://github.com/getplumber/plumber/issues/572) [#572](https://github.com/getplumber/plumber/issues/572)


### ✅ Tests

* **github:** a called job's resolved images keep no line ([7c3effa](https://github.com/getplumber/plumber/commit/7c3effa624b2111466d5c39fc2a1a0803d0b35b5)), closes [#572](https://github.com/getplumber/plumber/issues/572)
* **policies:** pin each line source of ISSUE-209 and ISSUE-309 ([b974fd6](https://github.com/getplumber/plumber/commit/b974fd6d5e58e881dcf3bbaef25c10bbc57fa4c6)), closes [#572](https://github.com/getplumber/plumber/issues/572)

## [0.7.11](https://github.com/getplumber/plumber/compare/v0.7.10...v0.7.11) (2026-10-21)


### ✨ Features

* **control,github:** a workflow lockfile pins steps, not reusable workflows ([07984e2](https://github.com/getplumber/plumber/commit/07984e2271c8ec672395338b873b73e8805248a8)), closes [gh-actions-lock#194](https://github.com/getplumber/gh-actions-lock/issues/194) [#542](https://github.com/getplumber/plumber/issues/542)
* **control,github:** ISSUE-701 accepts a tag backed by an immutable release ([9db85c9](https://github.com/getplumber/plumber/commit/9db85c925c33ee338a7ce0a8d07da4b813fdd88e)), closes [#421](https://github.com/getplumber/plumber/issues/421)


### 🔧 Chores

* **ci:** bump the github-actions group with 5 updates ([418f3fd](https://github.com/getplumber/plumber/commit/418f3fd8f6687eed946483e4ca52b39612a3b67b))


### 📚 Documentation

* **control:** a lockfile's presence is enough, GitHub enforces its coverage ([7272b17](https://github.com/getplumber/plumber/commit/7272b1702d2fa158fff51e42f917c9f7ac2304c9)), closes [#567](https://github.com/getplumber/plumber/issues/567) [#542](https://github.com/getplumber/plumber/issues/542) [#542](https://github.com/getplumber/plumber/issues/542)


### ✅ Tests

* **cmd:** cover sort and dedup of immutable release refs ([a05b314](https://github.com/getplumber/plumber/commit/a05b314eb31c224c9f0bbc9f9ca11916ef299e22))

## [0.7.10](https://github.com/getplumber/plumber/compare/v0.7.9...v0.7.10) (2026-10-21)


### 🔧 Chores

* **deps:** bump golang.org/x/term ([2860509](https://github.com/getplumber/plumber/commit/2860509d95daa03af91404c5cbd61a51e638b0af))

## [0.7.9](https://github.com/getplumber/plumber/compare/v0.7.8...v0.7.9) (2026-10-19)


### ✨ Features

* **control:** ISSUE-423, flag an invalid GitHub workflow file ([71f5467](https://github.com/getplumber/plumber/commit/71f546738d1ff5c208081ec71f71037f5d87ecef))


### 🐛 Bug Fixes

* **control,cmd:** wire workflowsMustBeValid like every live GitHub control ([f82148a](https://github.com/getplumber/plumber/commit/f82148a4ba49bc89b905ccab604c27972fbfd4f6))
* **control,github:** honest invalid-workflow log, drop the yaml prefix helper ([fe852d9](https://github.com/getplumber/plumber/commit/fe852d9560d4c99cd06fd4743c2b7a06afdba7d3))
* **control,policies:** never silently drop an invalid workflow file ([ccef650](https://github.com/getplumber/plumber/commit/ccef6505e24cd2a6632b5419a03fd1c160ab6511))
* **control:** every workflow invalid leaves CI controls not evaluated, not passed ([3f30010](https://github.com/getplumber/plumber/commit/3f300103ea5c4e5b64b833994d48c126e45b4764))
* **control:** follow the policy's own control tree in platform mode ([73b82e9](https://github.com/getplumber/plumber/commit/73b82e9db2e96974051eae94920102cb1bc20db2))
* **github:** compare duplicate YAML keys by source text, not YAML 1.1 value ([a8fbd14](https://github.com/getplumber/plumber/commit/a8fbd14acb8c441068eaefe706608c611c15d65d))
* **github:** duplicate YAML keys compare case-insensitively, as GitHub does ([c5cc37a](https://github.com/getplumber/plumber/commit/c5cc37a7d97424c270353e6eb0931d5d402678a7))
* **github:** separate an invalid workflow file from a collection failure ([a910afe](https://github.com/getplumber/plumber/commit/a910afeb34ee1b7dcf477e904b8f9937c125f53c))


### 📚 Documentation

* **control,github:** scope ISSUE-423 to YAML parse failures, pin out-of-scope files ([9b41d6e](https://github.com/getplumber/plumber/commit/9b41d6e99efddc8b6c3a4077cb38d6aec119521d))

## [0.7.8](https://github.com/getplumber/plumber/compare/v0.7.7...v0.7.8) (2026-10-19)


### ✨ Features

* **capability:** in platform mode the served capabilities are the whole list ([5ca84ca](https://github.com/getplumber/plumber/commit/5ca84ca6aa9cf59d9df7e9fde89bde12af1c29ed))

## [0.7.7](https://github.com/getplumber/plumber/compare/v0.7.6...v0.7.7) (2026-10-19)


### 🐛 Bug Fixes

* **cmd:** the platform push names the component version of the include that defines the running job ([75f9ed1](https://github.com/getplumber/plumber/commit/75f9ed1ea279a56bab3e02d1a6169e680249af5a)), closes [#562](https://github.com/getplumber/plumber/issues/562)

## [0.7.6](https://github.com/getplumber/plumber/compare/v0.7.5...v0.7.6) (2026-10-19)


### 🐛 Bug Fixes

* **github:** read a local action's entrypoint within the repository ([018074a](https://github.com/getplumber/plumber/commit/018074a97187c0d3ccc0edf9a1a0d5519d9c39a0))
* **github:** resolve only well-formed action references ([b06e171](https://github.com/getplumber/plumber/commit/b06e171a90a5aeee9ebb53957529e51334d685a0))
* **gitlab:** bound variable and local-include expansion ([13a6f97](https://github.com/getplumber/plumber/commit/13a6f97f673dab607755d4d5584faf3fec011933))

## [0.7.5](https://github.com/getplumber/plumber/compare/v0.7.4...v0.7.5) (2026-10-19)


### ✨ Features

* **capability:** the declarations from the context or .plumber.yaml, and the defaults command ([6686e3f](https://github.com/getplumber/plumber/commit/6686e3f091bee2f1972ff4465c868e4d66040edc))
* **capability:** the first recognizer and the five evidence rules ([31b1782](https://github.com/getplumber/plumber/commit/31b17822b62f5d6ddd9b57f9c5c7217767f1f5a4))
* **capability:** user-declared capabilities, the built-in list and the glob matcher ([024cce3](https://github.com/getplumber/plumber/commit/024cce3914c34a0cc5a1ba08d210bfba9606d7bc))
* **ir:** a job carries the keys of its artifacts.reports and the include that defined it ([8482d15](https://github.com/getplumber/plumber/commit/8482d15c54ca683beb05bdec9d8046b10579f3c1))
* **pbom:** the bill carries the recognized capabilities from the push and the --pbom artifact ([5541574](https://github.com/getplumber/plumber/commit/55415746dc68c5415b5c8d172a0428acc487031b))

## [0.7.4](https://github.com/getplumber/plumber/compare/v0.7.3...v0.7.4) (2026-10-18)


### 🔧 Chores

* **deps:** bump the go-dependencies group across 1 directory with 6 updates ([d8b6b08](https://github.com/getplumber/plumber/commit/d8b6b08855c45b5c917afa27d36e18f6d395fa01))

## [0.7.3](https://github.com/getplumber/plumber/compare/v0.7.2...v0.7.3) (2026-10-18)


### 🔧 Chores

* **ci:** bump the github-actions group across 1 directory with 14 updates ([c5b9cf0](https://github.com/getplumber/plumber/commit/c5b9cf0c24a1b7389a78d7629c0274a713efc555))

## [0.7.2](https://github.com/getplumber/plumber/compare/v0.7.1...v0.7.2) (2026-10-17)


### ✨ Features

* **github:** resolve composite actions and cross-repository reusable workflows into the pipeline with their provenance ([1ba603c](https://github.com/getplumber/plumber/commit/1ba603cdb514e1e535700dea61695261132f4898))


### 🐛 Bug Fixes

* **control,identity:** nested findings carry their chain, remediation and identity, the bill names nested includes ([35459d5](https://github.com/getplumber/plumber/commit/35459d5f4f69257c45f189e49c915ae7201abe26)), closes [#533](https://github.com/getplumber/plumber/issues/533)


### ✅ Tests

* **github,cmd:** goldens from the nested-actions reproduction, docs and the e2e recipe ([620b4de](https://github.com/getplumber/plumber/commit/620b4de274459229ad4f35041ca8bb48d8241d13)), closes [d/action.yml#L8](https://github.com/d/action.yml/issues/L8)

## [0.7.1](https://github.com/getplumber/plumber/compare/v0.7.0...v0.7.1) (2026-10-17)


### ✨ Features

* **github:** who can trigger a job, environments, inert jobs and the real token default ([717c944](https://github.com/getplumber/plumber/commit/717c944c71915c6c0f6ddb57e645e6381a96dc3e))
* **report:** every claim of a path carries its state, the Radar corpus as the regression gate ([b26a7ae](https://github.com/getplumber/plumber/commit/b26a7ae81d2884db329801c1ab763d7e7794df13))
* **score:** claim states and a three-valued evaluator for job conditions ([d3cb330](https://github.com/getplumber/plumber/commit/d3cb330d4f280d775a8f9caf524f1476d40b6bdc))
* **score:** the tier follows what is proven ([968840b](https://github.com/getplumber/plumber/commit/968840bd260f054001ddc9566c61efa93eacfc5c))

## [0.7.0](https://github.com/getplumber/plumber/compare/v0.6.5...v0.7.0) (2026-10-16)


### ⚠ BREAKING CHANGES

* **controls:** releaseWorkflowsMustNotRestoreUntrustedCache is renamed
untrustedTriggersMustNotWriteCache, and publishActions, cacheActions,
publishScriptPatterns, publishScriptExcludePatterns and allowedJobs are
removed. The old key is ignored with a warning; plumber config migrate
renames it. exemptWorkflows and exemptJobs accept the risk of a workflow
or a job, listed in the output. ISSUE-705 findings re-key (RecipeVersion 7).

### 🐛 Bug Fixes

* **controls:** flag cache write granted to untrusted triggers ([e8f9e5a](https://github.com/getplumber/plumber/commit/e8f9e5a7272285b797638828ddd51d01546ebb96)), closes [#533](https://github.com/getplumber/plumber/issues/533)


### ✅ Tests

* **controls:** pin every context a cache-mode expression can read ([8fbab2b](https://github.com/getplumber/plumber/commit/8fbab2bce7690daa3bd3e003dee8b48958a2a299))

## [0.6.5](https://github.com/getplumber/plumber/compare/v0.6.4...v0.6.5) (2026-10-16)


### ✨ Features

* **brand:** teal banner and terminal accent for the new identity ([4330818](https://github.com/getplumber/plumber/commit/43308181325a660f8a16c1d6ac7ee0770cc81bc0)), closes [#09C3C3](https://github.com/getplumber/plumber/issues/09C3C3)


### 📚 Documentation

* **readme:** teal wordmark in the plumber analyze recording ([5917a18](https://github.com/getplumber/plumber/commit/5917a183e112f4c3ed3e86762efd9fc2f8a11de3))

## [0.6.4](https://github.com/getplumber/plumber/compare/v0.6.3...v0.6.4) (2026-10-15)


### ✨ Features

* **controls:** exempt listed images on a forbidden tag ([b95c432](https://github.com/getplumber/plumber/commit/b95c4325ea9243f0d41002cbd857717f5bf83bc2))


### 📚 Documentation

* add a pull request template ([fff78d0](https://github.com/getplumber/plumber/commit/fff78d096e6a5c3354a43218b7eb20f472b4be14))

## [0.6.3](https://github.com/getplumber/plumber/compare/v0.6.2...v0.6.3) (2026-10-14)


### ✨ Features

* **cli:** the update notice names the upgrade command of the install channel ([7284a53](https://github.com/getplumber/plumber/commit/7284a53d3e7ff2628db90f85b0f0bf08daa8414a))


### ✅ Tests

* **cli:** pin the Homebrew prefixes alone and a go install build's version ([a193a10](https://github.com/getplumber/plumber/commit/a193a1031d134e49e76a2f874ac46aaefdc7a023))


### 👷 CI/CD

* prove that brew, mise and go install serve the latest release ([e25d155](https://github.com/getplumber/plumber/commit/e25d155f534309789c04c4aebea7be2e3321562b))
* the mise channel check resolves without the 24-hour release age ([af8ce1e](https://github.com/getplumber/plumber/commit/af8ce1e30da3e3ae8f958bba5a970d3bb10be7bd))

## [0.6.2](https://github.com/getplumber/plumber/compare/v0.6.1...v0.6.2) (2026-10-14)


### ✨ Features

* **report:** platform mode closes a withheld policy on the Score block too ([00ae5de](https://github.com/getplumber/plumber/commit/00ae5de556a4507da70dcbd4dcd942958f69a614))
* **report:** the withheld score closes on the Score block too ([0a909cf](https://github.com/getplumber/plumber/commit/0a909cf8d224b41d7b966838103693f2d40309d0))


### 🐛 Bug Fixes

* **report:** findings, never issues, in every user-facing text ([b809185](https://github.com/getplumber/plumber/commit/b80918596b53d189e76098e22f4432e1cb4f8b3e))


### 📚 Documentation

* **readme:** add Duplicati to the adopters row ([7d3a0e0](https://github.com/getplumber/plumber/commit/7d3a0e0bbad6c1f1de6815a193491929795b36f7)), closes [duplicati/duplicati#7259](https://github.com/duplicati/duplicati/issues/7259)


### ✅ Tests

* **report:** a degraded run writes its artifacts above the withheld block ([a0d6790](https://github.com/getplumber/plumber/commit/a0d6790d1425b9c2741e368bac840b1ba98c1ffc))

## [0.6.1](https://github.com/getplumber/plumber/compare/v0.6.0...v0.6.1) (2026-10-12)


### ✨ Features

* **conf:** trust Plumber's own GitLab component by default ([b400431](https://github.com/getplumber/plumber/commit/b400431f80eaa088592ad480f77b4940a1781804))
* **controls:** components and functions must come from authorized sources ([b2bb03a](https://github.com/getplumber/plumber/commit/b2bb03a6cb85107574864fa1600027be0a71df0c))
* **gitlab:** collect run: step functions and the registry host in the IR ([59c9ddd](https://github.com/getplumber/plumber/commit/59c9ddde55df1b0158f096b351684db6084e9aaf))
* **score:** component and function sources in the contextual score ([44c5d28](https://github.com/getplumber/plumber/commit/44c5d28676146ae99be9d391e3e9edc79a8d4a76))


### 🐛 Bug Fixes

* **build:** move to the Go 1.26.9 toolchain ([6449f05](https://github.com/getplumber/plumber/commit/6449f054e6e7e5a8183d12f34d295d6dbfabf975))

## [0.6.0](https://github.com/getplumber/plumber/compare/v0.5.24...v0.6.0) (2026-10-08)


### ⚠ BREAKING CHANGES

* **analyze:** score letters, --min-score and --min-points gates and badges now read the contextual score. Run with --score-profile v3 or set PLUMBER_ANALYZE_SCORE_PROFILE=v3 to keep the previous formula.

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01Ft8dmcMLK7V9XZh7JX4vzs

### ✨ Features

* **analyze:** the contextual score is the default, on every output, with the labelled corpus and the migration report ([41eff60](https://github.com/getplumber/plumber/commit/41eff6097504ed9a9b342c7bbf341398057c90e3))
* **situation:** job facts for attack paths, entry subjects, push trigger filters and cache inheritance ([89f30e4](https://github.com/getplumber/plumber/commit/89f30e45482f21ffd8b16addfc50c7db40db7a14))

## [0.5.24](https://github.com/getplumber/plumber/compare/v0.5.23...v0.5.24) (2026-10-08)


### ✨ Features

* **config:** exempt dependabot actions from the pin-by-SHA default ([834d9c4](https://github.com/getplumber/plumber/commit/834d9c4d1fd793b49e58528ed88de6399b0996c4))


### 📚 Documentation

* **readme:** add Outscale and Telstra to the adopters row ([428a960](https://github.com/getplumber/plumber/commit/428a96058ece0b0474d8025882e5d0e90064be2d))


### ✅ Tests

* **control:** pin the shipped pin-by-SHA trust boundary to GitHub-owned orgs ([ec5c1ef](https://github.com/getplumber/plumber/commit/ec5c1ef0afcaeb785beb7f8b75aff7317f9a69e8)), closes [#531](https://github.com/getplumber/plumber/issues/531)

## [0.5.23](https://github.com/getplumber/plumber/compare/v0.5.22...v0.5.23) (2026-10-07)


### ✨ Features

* **config:** trust jfrog-fastci actions in the default allowlist ([4b55d04](https://github.com/getplumber/plumber/commit/4b55d04c37a9b3fa975ce01b319ee26d80e4e407))

## [0.5.22](https://github.com/getplumber/plumber/compare/v0.5.21...v0.5.22) (2026-10-07)


### ✨ Features

* **config:** trust CodSpeedHQ actions in the default allowlist ([27f0d74](https://github.com/getplumber/plumber/commit/27f0d748b4cbedc83a7396bec9ad3c9abe8ca2a1))

## [0.5.21](https://github.com/getplumber/plumber/compare/v0.5.20...v0.5.21) (2026-10-07)


### ✨ Features

* **#362:** run the job in a dedicated environment ([69fc105](https://github.com/getplumber/plumber/commit/69fc1059229e5d167b838aeb834443abdf987360)), closes [#362](https://github.com/getplumber/plumber/issues/362)


### 📚 Documentation

* **#362:** scope GITLAB_TOKEN to the plumber environment ([85caadb](https://github.com/getplumber/plumber/commit/85caadb3153bce40c56a1a27fa179b60cab70ae0)), closes [#362](https://github.com/getplumber/plumber/issues/362)
* **readme:** add Stellarium to the adopters row ([338ab07](https://github.com/getplumber/plumber/commit/338ab0709d3404c119074c9d40fb5fd3c7a28217))

## [0.5.20](https://github.com/getplumber/plumber/compare/v0.5.19...v0.5.20) (2026-10-03)


### ✨ Features

* **control:** a role per issue code and one severity source ([d1a6b4a](https://github.com/getplumber/plumber/commit/d1a6b4a329449ed16dca1a8a8c22902a33edf771))

## [0.5.19](https://github.com/getplumber/plumber/compare/v0.5.18...v0.5.19) (2026-10-03)


### ✨ Features

* **control:** evaluate the situation facts and attach them to the analysis ([399b67d](https://github.com/getplumber/plumber/commit/399b67de7e1e9eae4ca4c67669f20153c2a461d1))
* **gitlab:** jobs carry only and except ([ce1bdf5](https://github.com/getplumber/plumber/commit/ce1bdf50a5c78e9b51e1791604ea01349faaeca4))
* **situation:** per-job situation facts and their engine entry point ([3f286fa](https://github.com/getplumber/plumber/commit/3f286fa64d6953d3a05d73fa2b5c4ec6a10ec297))

## [0.5.18](https://github.com/getplumber/plumber/compare/v0.5.17...v0.5.18) (2026-10-02)


### ✨ Features

* **github:** collect the repository visibility into the pipeline ([0f8e228](https://github.com/getplumber/plumber/commit/0f8e228503eec47466a6d5fb4b3da6f578a04dfb))
* **github:** jobs carry runs-on, needs, caches and artifacts ([7d98eff](https://github.com/getplumber/plumber/commit/7d98efff485cbd1e464a03844c1cfaa870da714a))
* **gitlab:** copy the project visibility onto the pipeline ([6f3c660](https://github.com/getplumber/plumber/commit/6f3c6609a666497673fba3b47f42b896f4bfba44))
* **gitlab:** jobs carry needs, caches, artifacts and environment ([b40dcc5](https://github.com/getplumber/plumber/commit/b40dcc5441e3a3e40b4bc671570244415ba51b92))
* **ir:** visibility, runs-on, needs, caches and artifacts on the pipeline model ([9bd2d5a](https://github.com/getplumber/plumber/commit/9bd2d5a8b4650972614915ca50eb94ef3e777fff))


### 📚 Documentation

* **readme:** use the official Resty logo in the adopters row ([40125a7](https://github.com/getplumber/plumber/commit/40125a7e23f7f9c3f29d595e51dba32a5a4af214))

## [0.5.17](https://github.com/getplumber/plumber/compare/v0.5.16...v0.5.17) (2026-10-02)


### ✨ Features

* **analyze:** accept the repository to scan as a positional target ([14f3908](https://github.com/getplumber/plumber/commit/14f39087e95df04d267cb64c8649562134528925))


### 📚 Documentation

* show the positional target in the remote-scan examples ([c991a47](https://github.com/getplumber/plumber/commit/c991a470b23ba197fa143b9ba44ac6eab7d124bd))

## [0.5.16](https://github.com/getplumber/plumber/compare/v0.5.15...v0.5.16) (2026-09-30)


### 🐛 Bug Fixes

* **docker:** build the image binary for the target platform ([8363ff5](https://github.com/getplumber/plumber/commit/8363ff5989e1962bb796b45b517b21f0135a0948))


### 📚 Documentation

* **contributing:** describe the release order and its operation ([0e07fa2](https://github.com/getplumber/plumber/commit/0e07fa2af83a34a0cf001c0fd23809987450119e))
* **readme:** focused CLI README with a real run GIF and a new banner ([4a1e7a3](https://github.com/getplumber/plumber/commit/4a1e7a38bd8b3ac576cbddb402d92548fcf3e465)), closes [getplumber/getplumber.io#438](https://github.com/getplumber/getplumber.io/issues/438)


### 👷 CI/CD

* **release:** add the scripts that pin the image digest at the tag ([9fca2fe](https://github.com/getplumber/plumber/commit/9fca2fecf83b2cdefa1720a2282e50634e7028ff))
* **release:** build the image before the tag, pin its digest in it ([858a132](https://github.com/getplumber/plumber/commit/858a13270b51c8d7fbef5b28c730922bd345b180))
* **release:** pin v0.5.15 refs [skip ci] ([20d607d](https://github.com/getplumber/plumber/commit/20d607de884abfa47020e939a5b5bfe055807d4e))

## [0.5.15](https://github.com/getplumber/plumber/compare/v0.5.14...v0.5.15) (2026-09-29)


### 🐛 Bug Fixes

* **cmd:** banner reads "CI/CD Security Scanner for GitHub & GitLab" ([806e12a](https://github.com/getplumber/plumber/commit/806e12af24726b19d4e694254bb2665a8e600697))
* **cmd:** banner reads just "CI/CD Security Scanner" ([ad8cd33](https://github.com/getplumber/plumber/commit/ad8cd337b435650f1d5433db5550b0d48085f2af))


### 👷 CI/CD

* **release:** pin v0.5.14 refs [skip ci] ([8b4214b](https://github.com/getplumber/plumber/commit/8b4214b3af36d5aeceb2e3cf4d01af62d1751a36))

## [0.5.14](https://github.com/getplumber/plumber/compare/v0.5.13...v0.5.14) (2026-09-29)


### 🐛 Bug Fixes

* **gitlab:** debug log keeps the GraphQL request side only ([56c0924](https://github.com/getplumber/plumber/commit/56c092473ba84d9e83c45c1bde925545ddd94002))
* **gitlab:** resolve image references only from variables the job can see ([e34aa5f](https://github.com/getplumber/plumber/commit/e34aa5fd4ce8225245a09948901c509e196cf2c0))


### 👷 CI/CD

* **release:** pin v0.5.13 refs [skip ci] ([6932291](https://github.com/getplumber/plumber/commit/69322917682f64d12c1a9a0de53a28becb8d9805))

## [0.5.13](https://github.com/getplumber/plumber/compare/v0.5.12...v0.5.13) (2026-09-29)


### ✨ Features

* **ir,github:** carry if conditions for jobs, actions and run scripts ([4195575](https://github.com/getplumber/plumber/commit/419557508ca2f205831f9ef9ee457f9389f4b470)), closes [#497](https://github.com/getplumber/plumber/issues/497)


### 🐛 Bug Fixes

* **policies:** resolve the cache-poisoning release path per trigger ([37dd0f8](https://github.com/getplumber/plumber/commit/37dd0f84cb30e64e9fd6fafb90853b6c13fe78d3)), closes [#497](https://github.com/getplumber/plumber/issues/497)


### 📚 Documentation

* **cache-poisoning:** describe the per-trigger resolution and ISSUE-717 everywhere the control is documented ([c626275](https://github.com/getplumber/plumber/commit/c626275434ca5a6d802e517e5995dac6f041e339)), closes [#497](https://github.com/getplumber/plumber/issues/497)


### 👷 CI/CD

* **release:** pin v0.5.12 refs [skip ci] ([6c3956c](https://github.com/getplumber/plumber/commit/6c3956c24fcb1d89660938466249b9b36e427e18))

## [0.5.12](https://github.com/getplumber/plumber/compare/v0.5.11...v0.5.12) (2026-09-28)


### ✨ Features

* **config:** trust the whole Microsoft Artifact Registry by default ([cb8ce1c](https://github.com/getplumber/plumber/commit/cb8ce1cc6609c3d369c7ce74c6766c6d6031adb7))


### 📚 Documentation

* **readme:** fix the quick start for zero-config runs and homebrew 6 tap trust ([bf30577](https://github.com/getplumber/plumber/commit/bf3057794ecf4c821c08d26869bd54dd76df64b6))


### 👷 CI/CD

* **release:** pin v0.5.11 refs [skip ci] ([9984299](https://github.com/getplumber/plumber/commit/99842996a0677a720ea0e009d6b3ad27609a48f1))

## [0.5.11](https://github.com/getplumber/plumber/compare/v0.5.10...v0.5.11) (2026-09-28)


### 🐛 Bug Fixes

* **sarif:** anchor a repository-level finding to the repository root ([af21030](https://github.com/getplumber/plumber/commit/af21030ef23790180cec8cf548f6f9fa8f060345)), closes [#352](https://github.com/getplumber/plumber/issues/352)


### 👷 CI/CD

* **release:** pin v0.5.10 refs [skip ci] ([3b6af14](https://github.com/getplumber/plumber/commit/3b6af14b803028a785a97c7327d24f4fd41ef51a))

## [0.5.10](https://github.com/getplumber/plumber/compare/v0.5.9...v0.5.10) (2026-09-27)


### 🐛 Bug Fixes

* **control:** a failed policy marks only the controls it emits, strict evaluation moves to the tests ([7f3dd6c](https://github.com/getplumber/plumber/commit/7f3dd6c1fded39e1b1a1d63c8e21cc0fede4aba9))
* **control:** a policy that fails to evaluate degrades the run instead of passing it ([ec9813e](https://github.com/getplumber/plumber/commit/ec9813e75a7c48f391792cdddbe84fbc06e18740)), closes [#489](https://github.com/getplumber/plumber/issues/489)
* **policies:** a recursive workspace upload packs .git, a Git dot-file does not ([e52a267](https://github.com/getplumber/plumber/commit/e52a267b3855b7771af587e4a79f3cdc4df59e83))
* **policies:** an upload of a path under the workspace does not pack .git ([07b0c26](https://github.com/getplumber/plumber/commit/07b0c26761fc97918ec95381293b6c7fd098ecb1))
* **policies:** artipacked handles several upload-artifact steps in one job ([d4e9402](https://github.com/getplumber/plumber/commit/d4e9402f981790a7cf3ab86fec1d23406e8cd1cb)), closes [#489](https://github.com/getplumber/plumber/issues/489)


### 👷 CI/CD

* **release:** pin v0.5.9 refs [skip ci] ([c93bf1c](https://github.com/getplumber/plumber/commit/c93bf1c71c2ba731082250cdce1a775980fe32a3))

## [0.5.9](https://github.com/getplumber/plumber/compare/v0.5.8...v0.5.9) (2026-09-27)


### 🐛 Bug Fixes

* **control:** derive the disabled-control set from ControlsConfig ([aa486ae](https://github.com/getplumber/plumber/commit/aa486aec4b4691928650d7cf18f1ff1f4d7f987a))


### ♻️ Refactoring

* one implementation for each duplicated helper ([7295e37](https://github.com/getplumber/plumber/commit/7295e37ea6d6e040da0612c2558eefb5cbc24807))


### 🔧 Chores

* consistent naming, comment forms and signatures across packages ([b8f9ab6](https://github.com/getplumber/plumber/commit/b8f9ab6a63b12dee2fddd46c63be5bb59b9d1938))


### 📚 Documentation

* package comments for every package, deprecated identity helper removed ([e541e17](https://github.com/getplumber/plumber/commit/e541e17337ed18b9163b59dc76022341849f41a3))


### ✅ Tests

* **gitlab:** pin NormalizeYAMLValue on nested, non-string-keyed and scalar input ([04b4e21](https://github.com/getplumber/plumber/commit/04b4e21f603a72b9718e682f3efba8d3af886ffb))


### 👷 CI/CD

* **release:** pin v0.5.8 refs [skip ci] ([22f7fcd](https://github.com/getplumber/plumber/commit/22f7fcd3fffbfe05e52adf3f85b79b9eb9f01ee7))

## [0.5.8](https://github.com/getplumber/plumber/compare/v0.5.7...v0.5.8) (2026-09-23)


### 🐛 Bug Fixes

* **cmd:** the bill mirrors the platform's byte and edge bounds, a bill the platform would refuse is omitted whole ([d94a6c0](https://github.com/getplumber/plumber/commit/d94a6c03bc65a30140fc6fbf8361be02b8275ce2))
* **gitlab,pbom:** a component include carries its project, the bill of materials can key the component ([34480c8](https://github.com/getplumber/plumber/commit/34480c89ad32f2b918b5caad53c959c004bae3ab))


### ✅ Tests

* **cmd:** the edge bound is pinned through the services and runner tags terms (review) ([7ba89d7](https://github.com/getplumber/plumber/commit/7ba89d77ed8a3c070b2449f0c8e3ef032be7366d))


### 👷 CI/CD

* **release:** pin v0.5.7 refs [skip ci] ([0dd46fb](https://github.com/getplumber/plumber/commit/0dd46fb26659102a3a3f01660d51eb0f06dd2ca0))

## [0.5.7](https://github.com/getplumber/plumber/compare/v0.5.6...v0.5.7) (2026-09-23)


### 🐛 Bug Fixes

* **cmd:** the bill's bounds are measured on the wire section, an image naming more than 500 jobs omits the bill ([91a74d9](https://github.com/getplumber/plumber/commit/91a74d9edd2a549f8fbbc7dfb09323a3d865f35f))
* **cmd:** the platform push carries the pipeline bill of materials (bom, schema 1, bounded) ([c0f1a21](https://github.com/getplumber/plumber/commit/c0f1a2156b09ebc5360d710b388a80bea4222645))
* **ir,gitlab,pbom:** a job carries its runner tags, the bill of materials names each job's services and tags ([1d3c9a6](https://github.com/getplumber/plumber/commit/1d3c9a634d256d38616b7e4bf51f3239167b3c5e))


### 👷 CI/CD

* **release:** pin v0.5.6 refs [skip ci] ([ab18ada](https://github.com/getplumber/plumber/commit/ab18adac56e4df973feac470ec9c20751b1a2f90))

## [0.5.6](https://github.com/getplumber/plumber/compare/v0.5.5...v0.5.6) (2026-09-22)


### 🐛 Bug Fixes

* **catalog:** the control catalog names the gitlab tier a control or a field requires (ask 56) ([8130a2c](https://github.com/getplumber/plumber/commit/8130a2ceb4b264c47d261c0e48873c39ed339af7))
* **configuration,policies:** the default branch is a forbidden include version by default, mr fields lose descriptions ([50a60b0](https://github.com/getplumber/plumber/commit/50a60b01f1286e84ce91bc0d88db936e83412d88))
* **control,configuration:** CTRL-102 is named container images must not use forbidden reference, the name copies agree ([7ebbb6a](https://github.com/getplumber/plumber/commit/7ebbb6af275276329ac83d8624c87e3938fb2c6b))
* **policies:** every gitlab finding message reads as one clear sentence with its technical tokens quoted ([c298ed0](https://github.com/getplumber/plumber/commit/c298ed0958fa593c4f0fa805aa3112877f9f2493))


### ✅ Tests

* **policies:** every rewritten label and message branch is rendered by the corpus, ISSUE-506 labels are complete ([18d0215](https://github.com/getplumber/plumber/commit/18d021539c2536ec8150ede597ad1778f1edd3e5))
* **policies:** the ISSUE-502 and ISSUE-601 message branches are asserted, the lint rejects empty backquotes ([9abef9a](https://github.com/getplumber/plumber/commit/9abef9a62efe6966b0a9d4251c74e3bb3645596b)), closes [#484](https://github.com/getplumber/plumber/issues/484)
* **policies:** the ISSUE-505 reasons are asserted and every string array in finding data passes the lint ([c684a76](https://github.com/getplumber/plumber/commit/c684a76b460293376a83c4498bc4867301732871))
* **policies:** the squash clause of ISSUE-506 and every ISSUE-413 detail branch render through the lint ([3ec811e](https://github.com/getplumber/plumber/commit/3ec811e52381faf3b4d0ce6ac1c0abbfdcd58449))


### 👷 CI/CD

* **release:** pin v0.5.5 refs [skip ci] ([d874910](https://github.com/getplumber/plumber/commit/d874910d8fac9471959cbdfe74224e9c5378ae9f))

## [0.5.5](https://github.com/getplumber/plumber/compare/v0.5.4...v0.5.5) (2026-09-22)


### 🐛 Bug Fixes

* **github:** a branch rename redirect is not a branch for ISSUE-402 ([ae2d2c2](https://github.com/getplumber/plumber/commit/ae2d2c211a5866495b456937c94b97c7ac9b3f00)), closes [#482](https://github.com/getplumber/plumber/issues/482) [#482](https://github.com/getplumber/plumber/issues/482)
* **gitlab:** spec:include input files contribute no jobs to attribution ([57d8c82](https://github.com/getplumber/plumber/commit/57d8c8259adc89571c8cdbb7acebb5bff76a72c2)), closes [#471](https://github.com/getplumber/plumber/issues/471) [#471](https://github.com/getplumber/plumber/issues/471)


### 👷 CI/CD

* **release:** pin v0.5.4 refs [skip ci] ([5dbcedb](https://github.com/getplumber/plumber/commit/5dbcedb5b4e05f90a9f7ef0e20f0c486c55dd42f))

## [0.5.4](https://github.com/getplumber/plumber/compare/v0.5.3...v0.5.4) (2026-09-21)


### ✨ Features

* **catalog:** export toggle semantics for behavior-switch booleans ([46c5014](https://github.com/getplumber/plumber/commit/46c501409e513599fd4c1a9e3374570ab9364690))


### 👷 CI/CD

* **release:** pin v0.5.3 refs [skip ci] ([a36dcb4](https://github.com/getplumber/plumber/commit/a36dcb482be211466d0c1f6cdb23c4e4f9531930))

## [0.5.3](https://github.com/getplumber/plumber/compare/v0.5.2...v0.5.3) (2026-09-19)


### 🐛 Bug Fixes

* **gitlab:** a required template matches its identity from the ref, not only its file path ([056e7c8](https://github.com/getplumber/plumber/commit/056e7c8a1b1f7add4efb94ce62d10862d705bc38))
* **gitlab:** a versioned template include keeps its template identity when the tag listing fails ([724aa10](https://github.com/getplumber/plumber/commit/724aa109314e2ef0a98b0f5f5fee5af7c0d999b0))
* **platform:** a linked run never calls GitLab for an include the platform served without its observation ([d990b31](https://github.com/getplumber/plumber/commit/d990b31821a4aa31b471ff9e1dbd9c741fcf39fb))
* **platform:** a version fact the platform did not serve reads as platform_observation_missing, not as a failed probe ([52e1c47](https://github.com/getplumber/plumber/commit/52e1c475b86ea131d6bdae02b996ee464146f5f9))


### 👷 CI/CD

* **release:** pin v0.5.2 refs [skip ci] ([cd7ef86](https://github.com/getplumber/plumber/commit/cd7ef86a1f0b0ac42a794a2b6638d83805e85516))

## [0.5.2](https://github.com/getplumber/plumber/compare/v0.5.1...v0.5.2) (2026-09-18)


### ✨ Features

* **identity:** recipe version 6, one identity per rule for ISSUE-405, ISSUE-408 and ISSUE-417 ([b4f43ed](https://github.com/getplumber/plumber/commit/b4f43eda2f2620ef77942c42cc62119b276ced99))
* **policies:** one finding per rule for missing required templates, components and actions (row 107) ([50f6cf7](https://github.com/getplumber/plumber/commit/50f6cf7cd78c635c79eff0a10c87930adecb57d7))


### 👷 CI/CD

* **release:** pin v0.5.1 refs [skip ci] ([0648860](https://github.com/getplumber/plumber/commit/06488605dca5221678e74826a9c88e60c79f578b))

## [0.5.1](https://github.com/getplumber/plumber/compare/v0.5.0...v0.5.1) (2026-09-17)


### 🐛 Bug Fixes

* **component:** run the plumber job on branch pipelines with an open MR and on plumber/ branches ([045fe6f](https://github.com/getplumber/plumber/commit/045fe6fcd179f0d0d7e680379a1a9230371d3299)), closes [#476](https://github.com/getplumber/plumber/issues/476)


### 📚 Documentation

* **component:** list when the plumber job runs and the workflow rule that avoids a duplicate pipeline ([c083e0a](https://github.com/getplumber/plumber/commit/c083e0a430f6b6f91300c69d9e6dec845618bee9)), closes [getplumber/plumber#476](https://github.com/getplumber/plumber/issues/476)


### 👷 CI/CD

* **release:** pin v0.5.0 refs [skip ci] ([1472696](https://github.com/getplumber/plumber/commit/1472696cbf44a5d6a61e944d49e8a5bbcdb61c7e))

## [0.5.0](https://github.com/getplumber/plumber/compare/v0.4.63...v0.5.0) (2026-09-17)


### ⚠ BREAKING CHANGES

* **identity:** every ISSUE-406 and ISSUE-409 finding re-keys; a dismissal made under recipe version 4 no longer suppresses them and the platform re-detects the issue once.

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01FUFtr3m8zC2mVNKVTQvaNz

### ✨ Features

* **identity:** recipe version 5, the override fingerprint keys ISSUE-406 and ISSUE-409 ([38c87b0](https://github.com/getplumber/plumber/commit/38c87b0f41e3f2deb1b205e92eaa66ac3095199c))
* **ir:** fingerprint an include's override content from the overridden keys and their values ([a8378a5](https://github.com/getplumber/plumber/commit/a8378a566d494912684e67cdecf65156dbc2c7be))
* **policies:** overridden findings carry the override fingerprint and the overridden jobs ([e133aba](https://github.com/getplumber/plumber/commit/e133aba7b289a6409776c5da3a0cb6a2a07f2e18))


### 🐛 Bug Fixes

* **ir:** the override fingerprint hashes the whole local job block, nested keys included ([12fac4c](https://github.com/getplumber/plumber/commit/12fac4cbc272594177f1271b52ab78e28d0bb164))


### 👷 CI/CD

* **release:** pin v0.4.63 refs [skip ci] ([9c6f60d](https://github.com/getplumber/plumber/commit/9c6f60da03cdaa35702d3c372cb21e8ec5049fd5))

## [0.4.63](https://github.com/getplumber/plumber/compare/v0.4.62...v0.4.63) (2026-09-14)


### ✨ Features

* **cmd:** push a linked run that evaluated nothing, with the marker the platform records (row 63) ([c713d04](https://github.com/getplumber/plumber/commit/c713d0459c8f540a8d287861e5c703cba271822b))
* **control:** drive platform-mode collection from the union of the resolved policies (row 62) ([f318bcb](https://github.com/getplumber/plumber/commit/f318bcbffa45e58766990c3c651a47840d02e1c2))


### 🐛 Bug Fixes

* **cmd:** ignore --controls and --skip-controls on a linked run (row 64) ([f93ed94](https://github.com/getplumber/plumber/commit/f93ed94265d8bbedcda49adb298536a97abc52b0))
* **cmd:** terminal, exit code and docs follow the policy verdicts on a linked run (row 62) ([9b5d4ff](https://github.com/getplumber/plumber/commit/9b5d4ff4e6df2d246a0d498b139f336c79b82ccb))


### ♻️ Refactoring

* **gitlab:** export the multi-document CI parser as ParseGitlabCIConf (row 54) ([0795790](https://github.com/getplumber/plumber/commit/0795790126fb4da92c4b0e731255d62b496987c2))


### 👷 CI/CD

* **release:** pin v0.4.62 refs [skip ci] ([1840df4](https://github.com/getplumber/plumber/commit/1840df493deca2b28add09484f5f5d5f629720af))

## [0.4.62](https://github.com/getplumber/plumber/compare/v0.4.61...v0.4.62) (2026-09-12)


### 🐛 Bug Fixes

* **gitremote:** eat every userinfo @ up to the last one before the path ([d370cbd](https://github.com/getplumber/plumber/commit/d370cbd49aed5127ab7f53498bdbeb59b50a7c4d))
* **platform:** a served empty include list is complete attribution, not unknown ([754ab69](https://github.com/getplumber/plumber/commit/754ab6909b07048359b02349f1d65b75421ce81c))
* **platform:** use the includes the resolve endpoint serves ([dc10a57](https://github.com/getplumber/plumber/commit/dc10a578aea6acebaf97c3496fab7530459db739))


### ✅ Tests

* **platform:** pin the no-attribution branch of the includes served line ([9b18a79](https://github.com/getplumber/plumber/commit/9b18a79e016aecfaaa8cedf1712e9843cb09ac9d))
* **platform:** pin the wire-level decode of resolve response includes ([4e2837d](https://github.com/getplumber/plumber/commit/4e2837d411892fa12d772e5f4527642743f80d00))


### 👷 CI/CD

* **release:** pin v0.4.61 refs [skip ci] ([cc366ec](https://github.com/getplumber/plumber/commit/cc366ec1261fbe5bac350a7114f1d55eae238139))

## [0.4.61](https://github.com/getplumber/plumber/compare/v0.4.60...v0.4.61) (2026-09-12)


### ✨ Features

* **configuration:** export nullable on schema fields so an editor knows when unset is meaningful ([6ce3630](https://github.com/getplumber/plumber/commit/6ce3630a2a9b5a098e4afbe882f326f4e9bcd992))
* **platform:** require --platform-allow-http before sending credentials to a plain-http platform ([fe0537c](https://github.com/getplumber/plumber/commit/fe0537c9e53b679bca389abc4c0a23aaf434c5e3))
* **scoring:** withhold the score when no control was evaluated ([230a389](https://github.com/getplumber/plumber/commit/230a3897b6249c300d6a6ce5bdb9efcf11a5f007))


### 🐛 Bug Fixes

* **cmd:** keep the degraded-collection message ahead of the withheld score ([d594e7f](https://github.com/getplumber/plumber/commit/d594e7f2db81b7ce4b701bcee4c408d3b006efd7))
* **scoring:** count a finding once per identity so the job and the platform score the same input ([ed43bb5](https://github.com/getplumber/plumber/commit/ed43bb5e81aa947890d9af76e556766fd8e3cd28))
* **utils:** strip userinfo from the parsed git remote so a token clone still matches the analyzed project ([b571f61](https://github.com/getplumber/plumber/commit/b571f61b249822c4c72127657404e4bb3834ed0f))


### 📚 Documentation

* **plans:** cli batch 2, platform decision rows 41, 45, 46, 51, 52 ([4148d57](https://github.com/getplumber/plumber/commit/4148d5712ff6ae3447498083fb0588a4420e9314))


### ✅ Tests

* **cmd:** assert the withheld-score gate line when controls exist but none was evaluated ([7ecdabc](https://github.com/getplumber/plumber/commit/7ecdabc6a31d36f60799f29b677ffd429763f925))
* **cmd:** pin the plain-http refusal on the GitHub analysis path ([894a527](https://github.com/getplumber/plumber/commit/894a527cc922380d4a74b50933314be14cd46be4))


### 👷 CI/CD

* **release:** pin v0.4.60 refs [skip ci] ([cb34e01](https://github.com/getplumber/plumber/commit/cb34e011033022edac1b6fcff27d1f951a29eef8))

## [0.4.60](https://github.com/getplumber/plumber/compare/v0.4.59...v0.4.60) (2026-09-11)


### ✨ Features

* **platform:** decode policy min_points and the push response's global score into a verdict ([83dbfba](https://github.com/getplumber/plumber/commit/83dbfba4a29c12d3289fdfa399241dde3fed2a3c))
* **platform:** evaluate resolved policies as first-class runs with no local fallback ([1fedc61](https://github.com/getplumber/plumber/commit/1fedc61831940190b8cdd34320fddc59ce1b1c0f))
* **platform:** in platform mode the resolved policies drive the log, the push and the exit code ([8f4b6ba](https://github.com/getplumber/plumber/commit/8f4b6bac65126834551a4fb9224d1e2b54337a43))
* **platform:** local gates, thresholds and the degraded exit are inert in platform mode ([551eac6](https://github.com/getplumber/plumber/commit/551eac6a1fa428b9207a14ef06523327803da856))
* **platform:** per-policy artifacts, badge and MR comment from the platform verdict ([5ef59c2](https://github.com/getplumber/plumber/commit/5ef59c2099575a373b285b70f693f99bd2c66fad)), closes [#467](https://github.com/getplumber/plumber/issues/467)
* **platform:** per-policy log sections and the platform verdict block ([13d0da9](https://github.com/getplumber/plumber/commit/13d0da926da10ac965caa4998ccbd0c03f6ab51c))


### 🐛 Bug Fixes

* **platform:** a --no-controls run is not platform mode in the summary ([65ae90c](https://github.com/getplumber/plumber/commit/65ae90cc6e57543755bee7b32d8abc71fda6b3b8))
* **platform:** carry each run's not-evaluable marks in its policy report entry ([d16571b](https://github.com/getplumber/plumber/commit/d16571b9e262830af85cae67046981cafb5cd4a0))
* **platform:** decode the gate strictly, only the global score tolerantly ([ef0733a](https://github.com/getplumber/plumber/commit/ef0733a5acd1cc5e07eb978ab6e691c06b5b3d59))
* **platform:** honest verdict line, collection diagnostics and header in platform mode ([db8aedf](https://github.com/getplumber/plumber/commit/db8aedfae0ac5b0c129225d62b11445c823251ac))
* **platform:** inventory runs keep their guards in platform mode, pin the run-level dismissal mark ([ee6de90](https://github.com/getplumber/plumber/commit/ee6de900cdc643a275e45f83b144f751b9941cf6))
* **platform:** platform-mode artifacts carry only the policies' verdicts ([b8c3411](https://github.com/getplumber/plumber/commit/b8c3411398bd32b46f1c04be4befc404ec3ada9b))
* **platform:** tolerant gate decode and validated global letter ([9c292fe](https://github.com/getplumber/plumber/commit/9c292fef1f924ed90fb181a9e43420edb4ec8fb4))
* **platform:** track the two image controls independently in pbom verdicts ([2928548](https://github.com/getplumber/plumber/commit/2928548bbcea7e682d318ac1be548ae9b083253d))


### 📚 Documentation

* **platform:** platform mode evaluates only the platform's policies and takes its verdict ([8ff0c69](https://github.com/getplumber/plumber/commit/8ff0c6902240144bd4db5410b98838fa55a19b8f))
* **platform:** replace em dashes and restore template backticks ([f73aa78](https://github.com/getplumber/plumber/commit/f73aa787ca47861265c4b59e256ec2718c72b5f8))


### ✅ Tests

* **platform:** cover outputControlEntries's multi-policy accumulation ([7e7fe68](https://github.com/getplumber/plumber/commit/7e7fe68076f34909d4318cd76d46f4cec1f0fe17))
* **platform:** cover the post-action and pbom summaries through the cmd path ([7e334ba](https://github.com/getplumber/plumber/commit/7e334ba1056cefa1ec0398fa4af150f47eaf4821))
* **platform:** cover the report's un-applied policy entry and min_points ([93b6185](https://github.com/getplumber/plumber/commit/93b6185a2fd51bbc07c353979309e2e0ae242a3e))
* **platform:** cover the union's not-evaluable swap and the degraded sections ([e10cc50](https://github.com/getplumber/plumber/commit/e10cc5017512fd1fdac84c08a59c633de34a11d7)), closes [#220](https://github.com/getplumber/plumber/issues/220)
* **platform:** pin the notEvaluable key removal in platform-mode json reports ([6cc5dd0](https://github.com/getplumber/plumber/commit/6cc5dd0621475c20c3a75c745d8ca7f85d72a9e0))


### 👷 CI/CD

* **release:** pin v0.4.59 refs [skip ci] ([8da00d4](https://github.com/getplumber/plumber/commit/8da00d42aee7c7a1b29526e3f7c2a32c69a06c5d))

## [0.4.59](https://github.com/getplumber/plumber/compare/v0.4.58...v0.4.59) (2026-09-10)


### ✨ Features

* **platform:** propagate platform dismissals: match, mark, exclude from the score, push the marker ([ffe94ce](https://github.com/getplumber/plumber/commit/ffe94cef81ca55856e9a152de8e7317a30044a18)), closes [#447](https://github.com/getplumber/plumber/issues/447)
* **scoring:** report an enabled but unconfigured control as not_evaluable (config_required) ([78ca84a](https://github.com/getplumber/plumber/commit/78ca84ac8773e25b0260669a3941ab6be13fae5c)), closes [#459](https://github.com/getplumber/plumber/issues/459)


### 🐛 Bug Fixes

* **platform:** declare the checkout safe for git and log why git failed ([31fa6e7](https://github.com/getplumber/plumber/commit/31fa6e714c0e26842094ee428ec522e898cc0b64)), closes [#464](https://github.com/getplumber/plumber/issues/464)
* **platform:** review follow-ups: pin the run-level dismissal path, harden the git helper, docs ([d6e1b03](https://github.com/getplumber/plumber/commit/d6e1b03b9a58124ce0683cc0f9378f47a402bfb0))


### 📚 Documentation

* **platform:** design and plan for the safe checkout, unconfigured controls and dismissal propagation ([4ad52a0](https://github.com/getplumber/plumber/commit/4ad52a0c98af856807b8efb603021b7cace7fcd6))


### 👷 CI/CD

* **release:** pin v0.4.58 refs [skip ci] ([65610c8](https://github.com/getplumber/plumber/commit/65610c8332b1b9e155a043f4a5aa1e3577343c01))

## [0.4.58](https://github.com/getplumber/plumber/compare/v0.4.57...v0.4.58) (2026-09-10)


### ✨ Features

* **platform:** export the score band and push final_points ([95216ef](https://github.com/getplumber/plumber/commit/95216ef76a24b1b6077bae8b2aa274f0d10d581c))


### 👷 CI/CD

* **release:** pin v0.4.57 refs [skip ci] ([d7bb560](https://github.com/getplumber/plumber/commit/d7bb560e3b0b582e07cc71972cc2114e285ce2f0))

## [0.4.57](https://github.com/getplumber/plumber/compare/v0.4.56...v0.4.57) (2026-09-09)


### ✨ Features

* **cidigest:** add the wire-stable ci config digest_v1 replica (ADR-0034 rule 1) ([3cb009c](https://github.com/getplumber/plumber/commit/3cb009ca0d651caa1173545cde1f2dde40f18e13))
* **platform:** decode project details, security policy, raw config and merge status from the snapshot ([f0abae3](https://github.com/getplumber/plumber/commit/f0abae3d2132fdc6d1cba27808cd0c0544cd6e47))
* **platform:** evaluate merge settings and security policy from the snapshot lanes ([1892301](https://github.com/getplumber/plumber/commit/1892301fa2f0e0ae1eb25f861c10bdda774d9179))
* **platform:** use the served merge status, ci errors and raw config ([607912c](https://github.com/getplumber/plumber/commit/607912cb3e2b32615095655c30e6373bb495bdae))


### 🐛 Bug Fixes

* **platform:** gate the served raw config on the anchor, validate the merge status ([628c343](https://github.com/getplumber/plumber/commit/628c34301eb415b4743b7617e1eed9912fbe83d5))
* **platform:** serve the raw config only at the snapshot's commit; name absent lanes ([7faf706](https://github.com/getplumber/plumber/commit/7faf706c673b9f22bf51916a968b7f381842f029))


### 📚 Documentation

* **platform:** design spec for platform-mode collection without a GitLab token ([640128f](https://github.com/getplumber/plumber/commit/640128f99114e46f159904ff29e762bc9b251fa5))
* **platform:** implementation plan for token-free platform-mode collection ([7c9e6d1](https://github.com/getplumber/plumber/commit/7c9e6d1c27b1f82a495371f31441b06cd892463d))
* **platform:** rescope the platform-mode work to the snapshot lanes the cli does not consume yet ([68c25e5](https://github.com/getplumber/plumber/commit/68c25e5576129681056e80867c81e6ca61a6ff1c))


### 👷 CI/CD

* **release:** pin v0.4.56 refs [skip ci] ([2c9b116](https://github.com/getplumber/plumber/commit/2c9b116abe4096e04456e0f1b1662756eb3b000d))

## [0.4.56](https://github.com/getplumber/plumber/compare/v0.4.55...v0.4.56) (2026-09-09)


### ✨ Features

* **catalog:** authored requiresConfig flag for controls inert without configuration ([#458](https://github.com/getplumber/plumber/issues/458)) ([747baab](https://github.com/getplumber/plumber/commit/747baabb1b15d57433b896526ebe3ba6d74051ba)), closes [getplumber/plumber#459](https://github.com/getplumber/plumber/issues/459)
* **catalog:** export the control/issue catalog as the single source of truth ([#458](https://github.com/getplumber/plumber/issues/458)) ([15ed919](https://github.com/getplumber/plumber/commit/15ed91957b1ed746cf63a98f6d4f2c8679a67964)), closes [#448](https://github.com/getplumber/plumber/issues/448)


### 🐛 Bug Fixes

* **catalog:** drop the false debug-trace default; the engine has no built-in list ([6a7c2dd](https://github.com/getplumber/plumber/commit/6a7c2dd6f3ef45dce289c1fdbaf82d0c44b84b93))
* **catalog:** rendered-string cleanup, contract guard tests and CI deadcode exemption ([#458](https://github.com/getplumber/plumber/issues/458)) ([8317e03](https://github.com/getplumber/plumber/commit/8317e03e526a85360019a69ea40bdbafc0b8f863))


### 📚 Documentation

* **catalog:** design spec and implementation plan for the catalog export ([#458](https://github.com/getplumber/plumber/issues/458)) ([6ebc83c](https://github.com/getplumber/plumber/commit/6ebc83ced4272ae162ea4bb93bbd846e5507721b))


### 👷 CI/CD

* **release:** pin v0.4.55 refs [skip ci] ([bad1d73](https://github.com/getplumber/plumber/commit/bad1d73e063cf3be2ec88591e5083b9fa46f17a7))

## [0.4.55](https://github.com/getplumber/plumber/compare/v0.4.54...v0.4.55) (2026-09-07)


### 🐛 Bug Fixes

* address review comment on [#442](https://github.com/getplumber/plumber/issues/442) ([0d67cd6](https://github.com/getplumber/plumber/commit/0d67cd63952c92ba6c370511e90f8d3b61735ec9))
* BUG: ISSUE-705 cannot see a ref-scoped type=gha buildx cache (scope= parameter ignored) ([#433](https://github.com/getplumber/plumber/issues/433)) ([25facb0](https://github.com/getplumber/plumber/commit/25facb03bda272faaa223c76f179269fa8c424f6))


### 👷 CI/CD

* **release:** pin v0.4.54 refs [skip ci] ([a5d3fd5](https://github.com/getplumber/plumber/commit/a5d3fd54c679e10dcb0e2b89fa122d2ecad75821))

## [0.4.54](https://github.com/getplumber/plumber/compare/v0.4.53...v0.4.54) (2026-09-07)


### 🐛 Bug Fixes

* **ci:** build release binaries with Go 1.26.6 ([a5fc07c](https://github.com/getplumber/plumber/commit/a5fc07c785f62dd7be14b4794104e7f7fea8ca6f)), closes [#446](https://github.com/getplumber/plumber/issues/446)


### 👷 CI/CD

* **release:** pin v0.4.53 refs [skip ci] ([b03e5d3](https://github.com/getplumber/plumber/commit/b03e5d3d5d168c741072f6833d2e9196a9e07066))

## [0.4.53](https://github.com/getplumber/plumber/compare/v0.4.52...v0.4.53) (2026-09-07)


### 🐛 Bug Fixes

* **image:** move to Alpine 3.23 and bump x/crypto to v0.56.0 to clear image CVEs ([77425b9](https://github.com/getplumber/plumber/commit/77425b918cc6cae638b51c4aa80b2897358b83cf))


### 👷 CI/CD

* **release:** pin v0.4.52 refs [skip ci] ([dcafb49](https://github.com/getplumber/plumber/commit/dcafb49afc4d56183289cfcafcc9f66142a39341))

## [0.4.52](https://github.com/getplumber/plumber/compare/v0.4.51...v0.4.52) (2026-09-03)


### ✨ Features

* **artifacts:** emit the analyzed commit ref in every artifact and the analyzed CI file in the JSON report ([#443](https://github.com/getplumber/plumber/issues/443)) ([15e5bd6](https://github.com/getplumber/plumber/commit/15e5bd69a5605aec893d65139bfe247a7dbdfbba))


### 👷 CI/CD

* **release:** pin v0.4.51 refs [skip ci] ([d71e846](https://github.com/getplumber/plumber/commit/d71e846c3c466dd81320057bed01aeb1a726ca85))

## [0.4.51](https://github.com/getplumber/plumber/compare/v0.4.50...v0.4.51) (2026-09-01)


### ✨ Features

* **catalog:** export human-readable control names and categories ([#440](https://github.com/getplumber/plumber/issues/440)) ([c50e9c7](https://github.com/getplumber/plumber/commit/c50e9c7d22cbe69b20cc9116a63436e422d68bca))


### ✅ Tests

* **platform:** assert display metadata on the decoded push body for all three finding branches ([2dbf0c5](https://github.com/getplumber/plumber/commit/2dbf0c51f59bd67b247ea6d5fc3c50fcd7a309ad))
* **platform:** pin the review-flagged guards from the platform-mode audit ([8261477](https://github.com/getplumber/plumber/commit/8261477b5517446daae54bff6f879dce69b8d086)), closes [#431](https://github.com/getplumber/plumber/issues/431)


### 👷 CI/CD

* **release:** pin v0.4.50 refs [skip ci] ([39b2b67](https://github.com/getplumber/plumber/commit/39b2b67cf1cc5ee5dff464b5e0d7682514cb5b1b))

## [0.4.50](https://github.com/getplumber/plumber/compare/v0.4.49...v0.4.50) (2026-08-31)


### ✨ Features

* **platform:** export include job attribution and consume includes[].jobs ([619949c](https://github.com/getplumber/plumber/commit/619949c6763f1eb4f7eae43f838f63133016b1a6))
* **platform:** fetch policies and collected data from the platform ([9e3fb7e](https://github.com/getplumber/plumber/commit/9e3fb7ed66d47d937a2adc14ee3d0bcf9dbacf27))
* **platform:** fire the resolve request at setup and collect it at first use ([97656cb](https://github.com/getplumber/plumber/commit/97656cb5a5ad2805c469b7ed88acda666071de46))


### 🐛 Bug Fixes

* **cmd:** compare the checkout remote to --gitlab-url ignoring the scheme ([bdc398e](https://github.com/getplumber/plumber/commit/bdc398ebe985d0d3824fc9387b961fd34958e45d))
* **gitlab:** a platform cache miss is not an authoritative empty variables listing ([4c6f96e](https://github.com/getplumber/plumber/commit/4c6f96e12ec485db6a32868d700a9cd38fadf4af))
* **gitlab:** normalise the nested-include comparison and export SplitComponentPath ([81322b0](https://github.com/getplumber/plumber/commit/81322b0122c5fd534fce0b344aa5e5d560416bee))
* **platform:** drop the sync ResolveRunConfig wrapper the deadcode gate rejects ([9f2bb87](https://github.com/getplumber/plumber/commit/9f2bb87210ceac50c83cd0b99b21ca2a4679dba6))
* **platform:** push effective_config as the flat per-provider controls map ([fd04954](https://github.com/getplumber/plumber/commit/fd049544f313c51da7b8b0ca5ddba4e93f54c004))


### 👷 CI/CD

* **release:** pin v0.4.49 refs [skip ci] ([0c96d72](https://github.com/getplumber/plumber/commit/0c96d722cda12c0049f05979c7e19dfa4f1df1ad))

## [0.4.49](https://github.com/getplumber/plumber/compare/v0.4.48...v0.4.49) (2026-08-31)


### 🐛 Bug Fixes

* **ci:** treat a review that completes without structured output as zero findings ([fb00f18](https://github.com/getplumber/plumber/commit/fb00f18348f7e149a1daa03a159f710e2358a637))


### ✅ Tests

* **cli:** pin that --no-controls keeps collected include versions ([a6ab96d](https://github.com/getplumber/plumber/commit/a6ab96df5fa33698438a3d208d60b298e97cf3e2)), closes [#435](https://github.com/getplumber/plumber/issues/435)


### 👷 CI/CD

* **release:** pin v0.4.48 refs [skip ci] ([c5bb99e](https://github.com/getplumber/plumber/commit/c5bb99e31f9581bd75925686c9bfc9bb599915c3))

## [0.4.48](https://github.com/getplumber/plumber/compare/v0.4.47...v0.4.48) (2026-08-28)


### ✨ Features

* **cli:** add --no-controls to produce artifacts without a verdict ([0768e95](https://github.com/getplumber/plumber/commit/0768e95a38a64bdbdfac0e6d57ff7e90a6b0f767))


### 👷 CI/CD

* **release:** pin v0.4.47 refs [skip ci] ([515390b](https://github.com/getplumber/plumber/commit/515390bd199eab3dab6c4fb948c15e2dd8ec7c54))

## [0.4.47](https://github.com/getplumber/plumber/compare/v0.4.46...v0.4.47) (2026-08-28)


### ✨ Features

* **controls:** grade artipacked by exploitability (ISSUE-307 low + ISSUE-310 high) ([d76162c](https://github.com/getplumber/plumber/commit/d76162c14918caba91b67f5e13294e5976835504))
* **controls:** ship checkoutMustNotPersistCredentials (ISSUE-307) ([4ff3a9d](https://github.com/getplumber/plumber/commit/4ff3a9d7f5fb1986c0dd313eae1f908e9827784a))


### 🐛 Bug Fixes

* **controls:** finish the ISSUE-310 wiring ([210aad6](https://github.com/getplumber/plumber/commit/210aad6af7ab6641a59bacce29666b3013214878))


### 👷 CI/CD

* **release:** pin v0.4.46 refs [skip ci] ([fa2385f](https://github.com/getplumber/plumber/commit/fa2385fc109164e9d59088dbaecdf0ae1e3c2d91))

## [0.4.46](https://github.com/getplumber/plumber/compare/v0.4.45...v0.4.46) (2026-08-28)


### ✨ Features

* **controls:** extend ISSUE-215 to github.event.inputs (gated) ([3bce177](https://github.com/getplumber/plumber/commit/3bce177e389df5efd9049bc57c41b0a01725dfd3))


### 🐛 Bug Fixes

* **policies:** drop the trigger gate on github.event.inputs ([98fe157](https://github.com/getplumber/plumber/commit/98fe1573ac70fb21dd1001d0f13d20ac41609fc9))


### 👷 CI/CD

* **release:** pin v0.4.45 refs [skip ci] ([7c463a9](https://github.com/getplumber/plumber/commit/7c463a9871d0d413640b2f64d2eadbdd6bec5031))

## [0.4.45](https://github.com/getplumber/plumber/compare/v0.4.44...v0.4.45) (2026-08-28)


### 🐛 Bug Fixes

* **policies:** one finding per dangerous variable in unsafe-variable-expansion ([1f78450](https://github.com/getplumber/plumber/commit/1f78450f26cd7593d231e878d2ca288f525db1d8))


### 👷 CI/CD

* **release:** pin v0.4.44 refs [skip ci] ([c0cf184](https://github.com/getplumber/plumber/commit/c0cf184c0534104cd3fbd7f828056c2910f83cad))

## [0.4.44](https://github.com/getplumber/plumber/compare/v0.4.43...v0.4.44) (2026-08-26)


### ✨ Features

* **controls:** add projectMustHaveSecurityPolicySource (ISSUE-601, GitLab Ultimate) and renumber workflowsMustHaveExplicitName to ISSUE-422 for site parity ([9d62204](https://github.com/getplumber/plumber/commit/9d6220491a232849a331b6963a23248792345905))


### 🐛 Bug Fixes

* **controls:** address review on the security policy source control ([0217d76](https://github.com/getplumber/plumber/commit/0217d76eae448a0fef640b3cbe0c9b518b3c1d9a))


### 📚 Documentation

* **controls:** update controls doc to make it more precise ([1eaca39](https://github.com/getplumber/plumber/commit/1eaca399400a00c598f3482991ecee6385c6fc80))


### 👷 CI/CD

* **release:** pin v0.4.43 refs [skip ci] ([cfb0484](https://github.com/getplumber/plumber/commit/cfb0484442e90b18d15a741dc9ad660057906e52))

## [0.4.43](https://github.com/getplumber/plumber/compare/v0.4.42...v0.4.43) (2026-08-26)


### ✨ Features

* **controls:** add mergeRequestSettingsMustBeCompliant (ISSUE-506) with a conditional Premium/Ultimate caveat for merge-train and merged-pipeline expectations ([6345dc4](https://github.com/getplumber/plumber/commit/6345dc4fafa5f820c88adb0c819f2d6d70436608))
* **controls:** make ISSUE-503 approval-settings findings read as current-vs-expected and add a Premium/Ultimate tier caveat when no protections are in effect ([deacbfb](https://github.com/getplumber/plumber/commit/deacbfb61edd900d1921c97b61739926ae7b9cfe))


### 🐛 Bug Fixes

* **controls:** address review on the MR approval/settings controls ([a70ef57](https://github.com/getplumber/plumber/commit/a70ef57aacd44906a8bfbf5e0f93a666427e2986))


### 👷 CI/CD

* **release:** pin v0.4.42 refs [skip ci] ([4d247c2](https://github.com/getplumber/plumber/commit/4d247c293183c21f81c6c5539da52980b4a8fcb3))

## [0.4.42](https://github.com/getplumber/plumber/compare/v0.4.41...v0.4.42) (2026-08-25)


### ✨ Features

* **controls:** Add MR approval rules controls ([a2dfb69](https://github.com/getplumber/plumber/commit/a2dfb6961365ed99684a54780ed0cc1bca4842b7)), closes [#412](https://github.com/getplumber/plumber/issues/412)


### 👷 CI/CD

* **release:** pin v0.4.41 refs [skip ci] ([0baded9](https://github.com/getplumber/plumber/commit/0baded912f54e9f112455a5b33892bfcbf909054))

## [0.4.41](https://github.com/getplumber/plumber/compare/v0.4.40...v0.4.41) (2026-08-24)


### ✨ Features

* **controls:** Import variables protected and masked controls ([8e9cdf0](https://github.com/getplumber/plumber/commit/8e9cdf0d1becfe06b556551acdc11ed731e60d03))


### 👷 CI/CD

* **release:** pin v0.4.40 refs [skip ci] ([91cd7c2](https://github.com/getplumber/plumber/commit/91cd7c2f4bbf9cca2ee90ebb3d25c2e58cc7e53a))

## [0.4.40](https://github.com/getplumber/plumber/compare/v0.4.39...v0.4.40) (2026-08-21)


### 🐛 Bug Fixes

* **docker:** stamp version metadata into the published image ([f88e404](https://github.com/getplumber/plumber/commit/f88e404a1e60aaa17b4d4b302278cf18713cc93c)), closes [#425](https://github.com/getplumber/plumber/issues/425)


### 👷 CI/CD

* **release:** pin v0.4.39 refs [skip ci] ([e93967c](https://github.com/getplumber/plumber/commit/e93967c99ed5d579ecc514d805b6367405d1ffc1))

## [0.4.39](https://github.com/getplumber/plumber/compare/v0.4.38...v0.4.39) (2026-08-17)


### ✨ Features

* **ci:** Add findings control library ([8864b2d](https://github.com/getplumber/plumber/commit/8864b2d14d7c1b43c0565afbfe26cfb97be34e98))


### 👷 CI/CD

* **release:** pin v0.4.38 refs [skip ci] ([a5fccb7](https://github.com/getplumber/plumber/commit/a5fccb72f5f47c68d97880f39448f5d64a6ca826))

## [0.4.38](https://github.com/getplumber/plumber/compare/v0.4.37...v0.4.38) (2026-08-17)


### ✨ Features

* **ci:** restore the contract platform push, key results by policy_id, act on the gate block ([43dd0f8](https://github.com/getplumber/plumber/commit/43dd0f8ad165627350af8d4669fadb01e78c1ffc)), closes [#410](https://github.com/getplumber/plumber/issues/410)


### 👷 CI/CD

* **release:** pin v0.4.37 refs [skip ci] ([c1a149f](https://github.com/getplumber/plumber/commit/c1a149fc13a719e337d9a310ed4cca807996c03b))

## [0.4.37](https://github.com/getplumber/plumber/compare/v0.4.36...v0.4.37) (2026-08-16)


### ✨ Features

* **ci:** Add --platform feature to integrate pushing of results per policy ([d6c5d84](https://github.com/getplumber/plumber/commit/d6c5d8480737b3297721631a0c4c6e3f4dae39c4))


### 🐛 Bug Fixes

* **ci:** bump Go toolchain to 1.26.6 for stdlib security fixes ([73f5ebe](https://github.com/getplumber/plumber/commit/73f5ebe36ba21a3620b451aa9bb0d0ba0c731915))


### 👷 CI/CD

* **release:** pin v0.4.36 refs [skip ci] ([77eb302](https://github.com/getplumber/plumber/commit/77eb302508a01932990e16b31463b3f7cc5014d9))

## [0.4.36](https://github.com/getplumber/plumber/compare/v0.4.35...v0.4.36) (2026-08-10)


### 🔧 Chores

* **deps:** bump github.com/open-policy-agent/opa ([f04befa](https://github.com/getplumber/plumber/commit/f04befad7511df8ad8700b2866953a692fbd034d))


### 👷 CI/CD

* **release:** pin v0.4.35 refs [skip ci] ([3b308ff](https://github.com/getplumber/plumber/commit/3b308ffa808f70522aee42bdca07ebba40a65418))

## [0.4.35](https://github.com/getplumber/plumber/compare/v0.4.34...v0.4.35) (2026-08-08)


### 🐛 Bug Fixes

* **config:** embed the shipped default in place ([a27b4a5](https://github.com/getplumber/plumber/commit/a27b4a5c465f19603000f02d08f7abedfcfe30a9)), closes [#405](https://github.com/getplumber/plumber/issues/405)


### 👷 CI/CD

* **release:** pin v0.4.34 refs [skip ci] ([d4bf27b](https://github.com/getplumber/plumber/commit/d4bf27b3709de1b20d675309b7b02e085eba548a))

## [0.4.34](https://github.com/getplumber/plumber/compare/v0.4.33...v0.4.34) (2026-08-07)


### ✨ Features

* **identity:** expose the finding-identity recipe and make job mean a job ([e7af327](https://github.com/getplumber/plumber/commit/e7af3273786dd9f332c0474697b4fd0393fb8fe4)), closes [#403](https://github.com/getplumber/plumber/issues/403)


### 👷 CI/CD

* **release:** pin v0.4.33 refs [skip ci] ([4a0c59d](https://github.com/getplumber/plumber/commit/4a0c59d189a408924c01cdde8b87b2e0c0e64aa7))

## [0.4.33](https://github.com/getplumber/plumber/compare/v0.4.32...v0.4.33) (2026-08-07)


### 🐛 Bug Fixes

* **github:** normalize SHA case and peel nested tag objects ([fbfacde](https://github.com/getplumber/plumber/commit/fbfacdedfde62fefad673085727c7cde74f32e84))
* **github:** resolve action pins that name an annotated tag object ([4016170](https://github.com/getplumber/plumber/commit/4016170c336cc4921a83a36862a615f58e9d37a1)), closes [#401](https://github.com/getplumber/plumber/issues/401)


### ⚡ Performance

* **github:** skip the tag object probe for refs that cannot be one ([eb9c669](https://github.com/getplumber/plumber/commit/eb9c669db0123a790c81f11aedf5e1ab085c591e))


### 🔧 Chores

* drop a stray worktree entry committed by mistake ([82c947f](https://github.com/getplumber/plumber/commit/82c947f3d3ee8c81f8148f928cac548fe3cf5036))


### 📚 Documentation

* **github:** record that the fork blind spot now covers tag objects ([4eeee96](https://github.com/getplumber/plumber/commit/4eeee967332e87e3ebda2da71a30fad3983ad4e3))


### ✅ Tests

* **github:** lock the collector-to-IR metadata handoff ([ccfc59b](https://github.com/getplumber/plumber/commit/ccfc59b39ef4cffd4d866b1620b2b9d61c754c9c))
* **github:** lock the zero-cost happy path for the tag object fallback ([fae517e](https://github.com/getplumber/plumber/commit/fae517e590f5c295852b9c5977b58dec5b5a2b6a))


### 👷 CI/CD

* **release:** pin v0.4.32 refs [skip ci] ([e84e2c0](https://github.com/getplumber/plumber/commit/e84e2c078d9e34a0b995098180746d3e4d191ccc))

## [0.4.32](https://github.com/getplumber/plumber/compare/v0.4.31...v0.4.32) (2026-08-06)


### ✨ Features

* **sarif:** surface the issue code, doc link and stable alert identity in GHAS ([74691c6](https://github.com/getplumber/plumber/commit/74691c621040606428f6e074f013498df68b01fc)), closes [#372](https://github.com/getplumber/plumber/issues/372)


### 👷 CI/CD

* **release:** pin v0.4.31 refs [skip ci] ([c75127f](https://github.com/getplumber/plumber/commit/c75127f9cd1b768dad098271331e7851f517040c))

## [0.4.31](https://github.com/getplumber/plumber/compare/v0.4.30...v0.4.31) (2026-08-06)


### 🔧 Chores

* **ci:** bump the github-actions group across 1 directory with 5 updates ([c67b731](https://github.com/getplumber/plumber/commit/c67b7313b65dea89a7d108ac6a5575f3b3f7e8f5))


### 👷 CI/CD

* **release:** pin v0.4.30 refs [skip ci] ([75037fd](https://github.com/getplumber/plumber/commit/75037fd51c29c09c5f59172d0b1eb74754df7018))

## [0.4.30](https://github.com/getplumber/plumber/compare/v0.4.29...v0.4.30) (2026-08-05)


### 🐛 Bug Fixes

* **misc:** Update various stale documentation and fix incorrect array size in catalog ([98b399a](https://github.com/getplumber/plumber/commit/98b399a98485a4c4b7c2ea8dcc4e59997502507d))


### 👷 CI/CD

* **release:** pin v0.4.29 refs [skip ci] ([72d4610](https://github.com/getplumber/plumber/commit/72d461056e592082b2747a72196ea5a1266e7ac5))

## [0.4.29](https://github.com/getplumber/plumber/compare/v0.4.28...v0.4.29) (2026-08-05)


### ✨ Features

* **artifacts:** Add controlName in the outputs + add status for json output  + add csv format ([c9a08b4](https://github.com/getplumber/plumber/commit/c9a08b4c106d18790c09cdc0cc63619c755333ca))
* **artifacts:** stable per-finding fingerprint in JSON, CSV, SARIF, GLSAST ([faf7040](https://github.com/getplumber/plumber/commit/faf70406bd8b56a4063c8d0fea5ad330d7dc71f0))
* **cli:** add OCSF Compliance Finding export (--ocsf) ([9a7ef68](https://github.com/getplumber/plumber/commit/9a7ef68547acef19fd4c31a473c31ae843b690f4))


### 👷 CI/CD

* **release:** pin v0.4.28 refs [skip ci] ([0637800](https://github.com/getplumber/plumber/commit/0637800ee26dafb61ef2763d787b31210c69b645))

## [0.4.28](https://github.com/getplumber/plumber/compare/v0.4.27...v0.4.28) (2026-08-03)


### 🐛 Bug Fixes

* **github:** resolve default branch even when branchMustBeProtected is off ([3fed560](https://github.com/getplumber/plumber/commit/3fed560c051fc32706c5b7365874841883430dc7))


### 👷 CI/CD

* **release:** pin v0.4.27 refs [skip ci] ([7b8933d](https://github.com/getplumber/plumber/commit/7b8933da38fabe2dca6d2dfc5e940da2d86fdd72))

## [0.4.27](https://github.com/getplumber/plumber/compare/v0.4.26...v0.4.27) (2026-08-03)


### 🐛 Bug Fixes

* **lint:** report all issues instead of golangci-lint's truncated default ([cb5739a](https://github.com/getplumber/plumber/commit/cb5739adcaf0ff3ad69901febd1f238d1aa8ee5a))


### ♻️ Refactoring

* remove 50 dead functions unreachable from main ([a28393c](https://github.com/getplumber/plumber/commit/a28393ca6bc1e6ba9c4620a3daeaade415ff8122))


### ✅ Tests

* **config:** cover GitLab trustedUrls narrowing with includePlumberDefaults to false ([46f09ed](https://github.com/getplumber/plumber/commit/46f09ed7d79a75e7f46577fb5132ea85d37f1e82)), closes [#365](https://github.com/getplumber/plumber/issues/365)


### 👷 CI/CD

* **lint:** gate on whole-program dead code detection ([0aac54c](https://github.com/getplumber/plumber/commit/0aac54c5fe9cbf6f5f52372f81c45c78ef7becbb))
* **release:** pin v0.4.26 refs [skip ci] ([e461736](https://github.com/getplumber/plumber/commit/e461736d107dcf87c104cf776bb8e517924cd89b))

## [0.4.26](https://github.com/getplumber/plumber/compare/v0.4.25...v0.4.26) (2026-07-31)


### 🐛 Bug Fixes

* **config:** trust getplumber/* actions in the shipped default config ([771ec58](https://github.com/getplumber/plumber/commit/771ec58e9f9b6a32a4eced9e2f66eef5166a52a0))


### 👷 CI/CD

* **release:** pin v0.4.25 refs [skip ci] ([65c0c08](https://github.com/getplumber/plumber/commit/65c0c08e88246f0ebdae9f4b654f359ddedb67d6))

## [0.4.25](https://github.com/getplumber/plumber/compare/v0.4.24...v0.4.25) (2026-07-31)


### ✨ Features

* **config:** layered .plumber.yaml configuration ([17d3fdb](https://github.com/getplumber/plumber/commit/17d3fdb55db4e305ad5de900a614a598c4a27193)), closes [#375](https://github.com/getplumber/plumber/issues/375)
* **defaultconfig:** curate the shipped default and source `config init` from it ([aebf2d1](https://github.com/getplumber/plumber/commit/aebf2d1d5d1160e2ea58eabf42419261e127a26c)), closes [#1](https://github.com/getplumber/plumber/issues/1)


### 🐛 Bug Fixes

* **control:** avoid allocation-size-overflow pattern flagged by CodeQL ([c6bca30](https://github.com/getplumber/plumber/commit/c6bca306a6938f9c4bbea4a06dfa76197afba838))


### 🔧 Chores

* **defaultconfig:** simplify the embedded-default build pipeline ([f55c7de](https://github.com/getplumber/plumber/commit/f55c7debec78b391a4d7f830d786e4ebe0077f1e))


### ✅ Tests

* adapt self-scan parity/gating tests to the GitHub-only self-scan config ([9c53bc2](https://github.com/getplumber/plumber/commit/9c53bc2a25971c4b581205664291be8b4956b47a))


### 👷 CI/CD

* **release:** pin v0.4.24 refs [skip ci] ([c90df59](https://github.com/getplumber/plumber/commit/c90df592871aa02473b288381e20ee59bdf002f3))

## [0.4.24](https://github.com/getplumber/plumber/compare/v0.4.23...v0.4.24) (2026-07-31)


### 🔧 Chores

* **readme:** smooth token-free scan wording ([8bc4c80](https://github.com/getplumber/plumber/commit/8bc4c807d1ed418599a1c466a32c0ae2d210b00a))


### 📚 Documentation

* **readme:** tidy config comment and auth wording ([b1e4ff7](https://github.com/getplumber/plumber/commit/b1e4ff7dc9245513a91dba8a1a20bba114902d09))


### 👷 CI/CD

* **release:** pin v0.4.23 refs [skip ci] ([cf6b908](https://github.com/getplumber/plumber/commit/cf6b908389f5a6b2719866a4dbedcd2b864644a8))

## [0.4.23](https://github.com/getplumber/plumber/compare/v0.4.22...v0.4.23) (2026-07-30)


### ✨ Features

* **gitlab:** allow an embedding host to inject a shared HTTP client ([2579221](https://github.com/getplumber/plumber/commit/2579221ef7f4ea771aaa8d1968d92d82b179688f))


### ✅ Tests

* **gitlab:** integration — a real Fetch collects through the injected client ([84e18ee](https://github.com/getplumber/plumber/commit/84e18eed4fdbd913554b1294f2ded84f10450329))


### 👷 CI/CD

* **release:** pin v0.4.22 refs [skip ci] ([3851e87](https://github.com/getplumber/plumber/commit/3851e87e25f45997c8cb646895e821958c56e57e))

## [0.4.22](https://github.com/getplumber/plumber/compare/v0.4.21...v0.4.22) (2026-07-29)


### 🔧 Chores

* **ci:** bump the github-actions group with 9 updates ([2b22f47](https://github.com/getplumber/plumber/commit/2b22f4784c17d02215b7ed31c7ae586241a03755))


### 👷 CI/CD

* **release:** pin v0.4.21 refs [skip ci] ([21941df](https://github.com/getplumber/plumber/commit/21941df6be4ddeb5eb6f6e156ded3e8faebf272e))

## [0.4.21](https://github.com/getplumber/plumber/compare/v0.4.20...v0.4.21) (2026-07-29)


### 🐛 Bug Fixes

* **ci:** Merge dependabot same type ([2d42c8c](https://github.com/getplumber/plumber/commit/2d42c8c114ca20860e55128a7816d4c9689256f4))


### 👷 CI/CD

* **release:** pin v0.4.20 refs [skip ci] ([0fe1eef](https://github.com/getplumber/plumber/commit/0fe1eef31011169b4086487a74b8134ad020cba4))

## [0.4.20](https://github.com/getplumber/plumber/compare/v0.4.19...v0.4.20) (2026-07-29)


### 🐛 Bug Fixes

* **ci:** Component version not getting autoamtically bumped. Remove extra text from PR. change default pr names ([5b8e3ef](https://github.com/getplumber/plumber/commit/5b8e3efaf75a2090007c035f25e2a67100db984d))


### 👷 CI/CD

* **release:** pin v0.4.19 refs [skip ci] ([9da670e](https://github.com/getplumber/plumber/commit/9da670ee9fe9a3ac2be203cd7d8d4fc101f26c11))

## [0.4.19](https://github.com/getplumber/plumber/compare/v0.4.18...v0.4.19) (2026-07-29)


### 🐛 Bug Fixes

* **ci:** PR body when writing to website ([5ee0d15](https://github.com/getplumber/plumber/commit/5ee0d15b4d299a746961a5d4b1f51c6cf920b89d))


### 👷 CI/CD

* **release:** pin v0.4.18 refs [skip ci] ([e91e449](https://github.com/getplumber/plumber/commit/e91e4492b1386e1030dff831ddfbc861e63687ad))

## [0.4.18](https://github.com/getplumber/plumber/compare/v0.4.17...v0.4.18) (2026-07-29)


### ✨ Features

* **ci:** Automate component and documentation upgrade ([a0fea4a](https://github.com/getplumber/plumber/commit/a0fea4a57389236bcd14b4a7bce2f4fe2eee3708))


### 👷 CI/CD

* **release:** pin v0.4.17 refs [skip ci] ([6371abc](https://github.com/getplumber/plumber/commit/6371abc35796f8809bce3188309e7c896217d1e0))

## [0.4.17](https://github.com/getplumber/plumber/compare/v0.4.16...v0.4.17) (2026-07-29)


### 🐛 Bug Fixes

* **conf:** restore gitlab controls in self-scan .plumber.yaml ([34a4cbf](https://github.com/getplumber/plumber/commit/34a4cbf8dd84a49b1282b7e2dbb3f56f2c53ad27))


### 👷 CI/CD

* **release:** pin v0.4.16 refs [skip ci] ([cbb9172](https://github.com/getplumber/plumber/commit/cbb9172b5d8ad6de6002c1e8dfee749c9f90e970))

## [0.4.16](https://github.com/getplumber/plumber/compare/v0.4.15...v0.4.16) (2026-07-24)


### ✨ Features

* **output:** restructure control output into clear Passed/Skipped/Failed sections ([78b576f](https://github.com/getplumber/plumber/commit/78b576f8451f2af02381f4f1c7efbdca559682fb))


### 👷 CI/CD

* **release:** pin v0.4.15 refs [skip ci] ([5ad6b54](https://github.com/getplumber/plumber/commit/5ad6b5472460107be9975c155930f86bbc2adbd3))

## [0.4.15](https://github.com/getplumber/plumber/compare/v0.4.14...v0.4.15) (2026-07-24)


### 🐛 Bug Fixes

* **controls:** don't score GitHub-only controls on GitLab runs — gate findings by provider applicability so plumberScore.counts matches the rendered controls ([#349](https://github.com/getplumber/plumber/issues/349)) ([6cc38ec](https://github.com/getplumber/plumber/commit/6cc38ecc7d179f7d3588dd9aa72d5f53751300a8))


### 📚 Documentation

* **template:** Update comment in template and add version reference section in contributing ([5a6ec4e](https://github.com/getplumber/plumber/commit/5a6ec4e9a0de87361a6fdfd7abb243e1e3b23a50))


### 👷 CI/CD

* **release:** pin v0.4.14 refs [skip ci] ([f85f762](https://github.com/getplumber/plumber/commit/f85f762b466720b949c5da9d13274ee0e5beb4fe))

## [0.4.14](https://github.com/getplumber/plumber/compare/v0.4.13...v0.4.14) (2026-07-24)


### 🐛 Bug Fixes

* **ci:** Fix vuln and update grype ref ([6607bb8](https://github.com/getplumber/plumber/commit/6607bb863630b098daf8feda0c17a030efb5c309))


### 👷 CI/CD

* **release:** pin v0.4.13 refs [skip ci] ([8472496](https://github.com/getplumber/plumber/commit/8472496e62395bc130896b5e8a17d302539b0730))

## [0.4.13](https://github.com/getplumber/plumber/compare/v0.4.12...v0.4.13) (2026-07-24)


### ✨ Features

* **cli:** fall back to the built-in default config when no .plumber.yaml is found instead of failing, so scans work with zero setup. Remove the redundant config baked into the Docker image and drop the stale 'global config' wording ([#326](https://github.com/getplumber/plumber/issues/326)). ([9a1ea62](https://github.com/getplumber/plumber/commit/9a1ea62a70fc3314e26f0bd40a4b8365125c93e8))


### 👷 CI/CD

* **release:** pin v0.4.12 refs [skip ci] ([9da2169](https://github.com/getplumber/plumber/commit/9da2169c9fbc082c36158fe6769d7a9cf2750f2b))

## [0.4.12](https://github.com/getplumber/plumber/compare/v0.4.11...v0.4.12) (2026-07-20)


### 🐛 Bug Fixes

* **cli:** clearer, less noisy terminal output for analyze ([f33fe10](https://github.com/getplumber/plumber/commit/f33fe10649fdfac19ace44aa51ce0cbc80c3098f))


### 👷 CI/CD

* **release:** pin v0.4.11 refs [skip ci] ([a24f952](https://github.com/getplumber/plumber/commit/a24f9528fc5b0c70573bcfd114d8b55b59282cd0))

## [0.4.11](https://github.com/getplumber/plumber/compare/v0.4.10...v0.4.11) (2026-07-20)


### ✨ Features

* **controls:** actionsMustNotExecuteMutableRemoteCode (ISSUE-714/715/716) ([4357428](https://github.com/getplumber/plumber/commit/43574281418d8599a849659a6d5469aff9df904b)), closes [#295](https://github.com/getplumber/plumber/issues/295)
* **github:** detect mutable exec in Docker-image actions ([18be485](https://github.com/getplumber/plumber/commit/18be485a140dd10b26c1400c6639b154f2d9b7cd))


### 🐛 Bug Fixes

* **control:** emit actionsMustNotExecuteMutableRemoteCode findings in JSON output ([ceb92e4](https://github.com/getplumber/plumber/commit/ceb92e4b5b531bdc6e5b9d602ba8339f91ebaeee))
* **github:** cut false positives in actionsMustNotExecuteMutableRemoteCode and gate its source fetch on the control being enabled ([#299](https://github.com/getplumber/plumber/issues/299)) ([46ed6c5](https://github.com/getplumber/plumber/commit/46ed6c50fb114dd71f077a508a29f4edad0c8c5b))


### 👷 CI/CD

* **release:** pin v0.4.10 refs [skip ci] ([a7e5614](https://github.com/getplumber/plumber/commit/a7e5614cf3e22c337d32797d1d9584a6a401cb2a))

## [0.4.10](https://github.com/getplumber/plumber/compare/v0.4.9...v0.4.10) (2026-07-20)


### 🐛 Bug Fixes

* **cli:** render the progress bar only on a TTY, clarify --print vs --verbose semantics, drop dead LogLevel ([#309](https://github.com/getplumber/plumber/issues/309)) ([7fbc954](https://github.com/getplumber/plumber/commit/7fbc9541716eba7fa8b4457052ec724c5d94a1e0))


### 👷 CI/CD

* **release:** pin v0.4.9 refs [skip ci] ([4352de9](https://github.com/getplumber/plumber/commit/4352de9147ff008b56ae37f601d362be1e255ee8))

## [0.4.9](https://github.com/getplumber/plumber/compare/v0.4.8...v0.4.9) (2026-07-20)


### ✨ Features

* **controls:** Rename jobName to job. Add uses and ref to the output, highlighting offending lines better ([70b3c24](https://github.com/getplumber/plumber/commit/70b3c24c2a6a2ff3f7357d371066d77c49e1d8d0))


### 👷 CI/CD

* **release:** pin v0.4.8 refs [skip ci] ([cca202e](https://github.com/getplumber/plumber/commit/cca202e5bcaac15f576e77390aa9cfda8b878d27))

## [0.4.8](https://github.com/getplumber/plumber/compare/v0.4.7...v0.4.8) (2026-07-16)


### 🔧 Chores

* **ci:** bump actions/setup-node from 6.4.0 to 7.0.0 ([97ddc98](https://github.com/getplumber/plumber/commit/97ddc985aea3d4df10684d102fe420a65ec6c811))


### 👷 CI/CD

* **release:** pin v0.4.7 refs [skip ci] ([0d2e256](https://github.com/getplumber/plumber/commit/0d2e2565c73e0ea0ec223eef61b07f371d9bfdf3))

## [0.4.7](https://github.com/getplumber/plumber/compare/v0.4.6...v0.4.7) (2026-07-16)


### 🔧 Chores

* **ci:** bump docker/metadata-action from 6.1.0 to 6.2.0 ([dfaef4f](https://github.com/getplumber/plumber/commit/dfaef4f3d6875a84d4f5e42ba6c7f5e62c394f57))


### 👷 CI/CD

* **release:** pin v0.4.6 refs [skip ci] ([89d5b1d](https://github.com/getplumber/plumber/commit/89d5b1daab297cd72e370b38e23dcef0bd708754))

## [0.4.6](https://github.com/getplumber/plumber/compare/v0.4.5...v0.4.6) (2026-07-16)


### 🔧 Chores

* **ci:** bump github/codeql-action/autobuild from 4.36.2 to 4.37.0 ([ba7655e](https://github.com/getplumber/plumber/commit/ba7655e999c794f77c219a251213a07e6aec3c69))
* **ci:** bump github/codeql-action/init from 4.36.2 to 4.37.0 and bump github/codeql-action/analyze from 4.36.2 to 4.37.0 ([4c18e43](https://github.com/getplumber/plumber/commit/4c18e43380848976576a6dc4aab075acf2e1fa77))


### 👷 CI/CD

* **release:** pin v0.4.5 refs [skip ci] ([4100ab7](https://github.com/getplumber/plumber/commit/4100ab787380b16237b62ac794b5faf357e3b656))

## [0.4.5](https://github.com/getplumber/plumber/compare/v0.4.4...v0.4.5) (2026-07-16)


### 🔧 Chores

* **deps:** bump golang.org/x/term from 0.44.0 to 0.45.0 ([81627ba](https://github.com/getplumber/plumber/commit/81627ba4f58b6d8fb8e2145e07f65e377ed74ff8))


### 👷 CI/CD

* **release:** pin v0.4.4 refs [skip ci] ([aafbcee](https://github.com/getplumber/plumber/commit/aafbceed9f01d77beabd6e910dadccae7a64ece1))

## [0.4.4](https://github.com/getplumber/plumber/compare/v0.4.3...v0.4.4) (2026-07-16)


### 🔧 Chores

* **cleanup:** Remove gitleaks fully ([a2ad6fb](https://github.com/getplumber/plumber/commit/a2ad6fb31a299c7ef102840a721f0dd45b1b36c4))


### 📚 Documentation

* **template:** Update commented version in template ([dace2c4](https://github.com/getplumber/plumber/commit/dace2c4e72445925e70764dd53c5632d301f41cb))


### 👷 CI/CD

* **release:** pin v0.4.3 refs [skip ci] ([3e7d693](https://github.com/getplumber/plumber/commit/3e7d6933189432f9a2ebcc2f6ba813bef7916179))

## [0.4.3](https://github.com/getplumber/plumber/compare/v0.4.2...v0.4.3) (2026-07-14)


### 🔧 Chores

* use issue types instead of labels/title prefixes in bug_report.md ([989ff04](https://github.com/getplumber/plumber/commit/989ff0413d6ca786592fb4d0272dffeaa98a6089))
* use issue types instead of labels/title prefixes in feature_request.md ([488592f](https://github.com/getplumber/plumber/commit/488592f0625d6b0cbebe30103d7308f338b5ed53))


### 👷 CI/CD

* **release:** pin v0.4.2 refs [skip ci] ([2276ce6](https://github.com/getplumber/plumber/commit/2276ce66e45b5abfcca13a22fa971efff518d322))

## [0.4.2](https://github.com/getplumber/plumber/compare/v0.4.1...v0.4.2) (2026-07-10)


### 🐛 Bug Fixes

* **gate:** restore the pre-0.4.0 pass for GitHub repositories without (usable) workflows ([f22f5ef](https://github.com/getplumber/plumber/commit/f22f5efbf3115db3af0c17ec00f7329e936fd803))


### 👷 CI/CD

* **release:** pin v0.4.1 refs [skip ci] ([b885b8b](https://github.com/getplumber/plumber/commit/b885b8b7848ec3050932b658e06c368b79825287))

## [0.4.1](https://github.com/getplumber/plumber/compare/v0.4.0...v0.4.1) (2026-07-10)


### ✨ Features

* **control:** Add control actionRefsMustExistUpstream that emits issue 707 ([b9817e3](https://github.com/getplumber/plumber/commit/b9817e3a9d5a907ae70c089bc75bc74a00afaf3e))


### 👷 CI/CD

* **release:** pin v0.4.0 refs [skip ci] ([ddcfee6](https://github.com/getplumber/plumber/commit/ddcfee676cb4ed67dc920460259b79ea0e4bd732))

## [0.4.0](https://github.com/getplumber/plumber/compare/v0.3.101...v0.4.0) (2026-07-10)


### ⚠ BREAKING CHANGES

* **gate:** the JSON report and the GitHub Action no longer expose
'compliance'; 'passed' is redefined as 'score gate met'; the default
artifact name changed to plumber-report. Runs with nothing scoreable
now fail closed (exit 1): on GitHub, a repository with no workflows
previously passed the compliance gate and now fails, and a
configuration that enables zero controls for the scanned provider (or
a skip-all filter) also fails instead of passing with a perfect
score. Skip Plumber or use soft-fail on repos that intentionally have
no CI.

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>

### ✨ Features

* **gate:** gate runs on the Plumber Score, drop the compliance percentage ([2bd2639](https://github.com/getplumber/plumber/commit/2bd26393123ebe29f2d6c04c4acbc5f54c055413)), closes [#320](https://github.com/getplumber/plumber/issues/320) [#320](https://github.com/getplumber/plumber/issues/320)


### 👷 CI/CD

* **claude:** use claude-opus-4-8 for PR review checks ([0c65684](https://github.com/getplumber/plumber/commit/0c65684441d67fcc9fe10ba07b4f4a25c73e9f48))
* **release:** pin v0.3.101 refs [skip ci] ([e209f31](https://github.com/getplumber/plumber/commit/e209f31449268f99df14022cc39a0e20b5768d6c))

## [0.3.101](https://github.com/getplumber/plumber/compare/v0.3.100...v0.3.101) (2026-07-10)


### ✨ Features

* **control:** Add control to check for cache poisoning releaseWorkflowsMustNotRestoreUntrustedCache ([2272c47](https://github.com/getplumber/plumber/commit/2272c47479e1cd53e0c684e2804d4f07cceb0f9d))


### 🐛 Bug Fixes

* **control:** close review FP/FN gaps in cache-poisoning control ([6b3a01b](https://github.com/getplumber/plumber/commit/6b3a01b1bce0de1bc26c995b921ec64aa5f495ef))
* **control:** Fix init to contain more default values ([3b37256](https://github.com/getplumber/plumber/commit/3b37256855fb15fb1c13abaf34f16e1bce4e9c81))


### 👷 CI/CD

* **release:** pin v0.3.100 refs [skip ci] ([3baf582](https://github.com/getplumber/plumber/commit/3baf582fea1f3240979cacfc03435410006c847a))

## [0.3.100](https://github.com/getplumber/plumber/compare/v0.3.99...v0.3.100) (2026-07-09)


### 🐛 Bug Fixes

* **docker:** build with Go 1.26.5 to clear GO-2026-4970 (Container Scan) ([7d7921d](https://github.com/getplumber/plumber/commit/7d7921d79f195eef8c0eb39360977f0783956850))


### 👷 CI/CD

* add advisory Claude PR review automation ([3d2dca6](https://github.com/getplumber/plumber/commit/3d2dca6b45445ec7f9b93806203c3d919f1e9bd4))
* **claude:** close review-agent secret-exfil surface + dedup/reliability ([e0d4057](https://github.com/getplumber/plumber/commit/e0d40577752eb1e1ddcd59c2f4fe91239021d4de))
* **claude:** extract poster logic to a unit-tested module ([ad39721](https://github.com/getplumber/plumber/commit/ad39721b8c87cdf4cc945ca6a9d1d05a0bf14e84))
* **claude:** fix dedup/redaction/sandbox issues from self-review ([26ae307](https://github.com/getplumber/plumber/commit/26ae3074c503261c1370fca8ae4eb496bbd5b537))
* **claude:** fix fingerprint/sanitize/parse bugs + add a relevance bar ([c370371](https://github.com/getplumber/plumber/commit/c3703715fdfbacaa83917418f177c4bc963b7b4b))
* **claude:** fix stateful posting bugs from cursor review ([897d3d1](https://github.com/getplumber/plumber/commit/897d3d11357e552702fb64271758bf025578ade2))
* **claude:** harden dedup fence, unanchored-on-failure, multi-line summary ([7748dd9](https://github.com/getplumber/plumber/commit/7748dd9ae40ee73536cf189a623c245d182c7628))
* **claude:** post each finding as a resolvable review comment ([5f6c56b](https://github.com/getplumber/plumber/commit/5f6c56b6f8c286e9b2eab0ce2f59e1a84f0652c0))
* **claude:** prompt for whole-system, cross-run review ([c079b1a](https://github.com/getplumber/plumber/commit/c079b1ada13e2594eedff96e11894c27992d2595))
* **claude:** semantic dedup of reworded findings via Haiku ([f23ee28](https://github.com/getplumber/plumber/commit/f23ee28a2c14371995b4af479d430f19a35f6e41))
* **claude:** stop the review from reviewing its own machinery ([ab52069](https://github.com/getplumber/plumber/commit/ab520695521f454e07d6a3dedbaa2db8e2be6598))
* **claude:** strip planted markers from untrusted finding text ([5a3d334](https://github.com/getplumber/plumber/commit/5a3d334398c855fcfb7044f0649c8bfc392a3614))
* **claude:** use Sonnet for semantic dedup to cut duplicate comments ([902f900](https://github.com/getplumber/plumber/commit/902f900f1602980f7bfce0a9d9fc3e8d34d235a8))
* fix scripts-test to pass the test file explicitly ([ffd7b4c](https://github.com/getplumber/plumber/commit/ffd7b4c4ae2794d7f39ab9c6bc58b1ea66718abe))
* **release:** pin v0.3.99 refs [skip ci] ([8f851d5](https://github.com/getplumber/plumber/commit/8f851d55f1c95afd107da5c521be00d9a63eab52))

## [0.3.99](https://github.com/getplumber/plumber/compare/v0.3.98...v0.3.99) (2026-07-08)


### 🐛 Bug Fixes

* **control:** Update control rendered display name for workflowMustNotExportEntireSecretsContext ([253822e](https://github.com/getplumber/plumber/commit/253822e4ce81b91f5ef1715cdca17d3153c009d0))


### 👷 CI/CD

* **release:** pin v0.3.98 refs [skip ci] ([adbdb12](https://github.com/getplumber/plumber/commit/adbdb12b03c95cf8faddf3ec44e44cdd2af86765))

## [0.3.98](https://github.com/getplumber/plumber/compare/v0.3.97...v0.3.98) (2026-07-08)


### 🐛 Bug Fixes

* **build:** bump Go toolchain to 1.26.5 / 1.25.12 for GO-2026-5856 ([868b45e](https://github.com/getplumber/plumber/commit/868b45ebe51cf48ddf4c1feb9e96d3d030bb9e10))


### 👷 CI/CD

* **release:** pin v0.3.97 refs [skip ci] ([3f0c5d9](https://github.com/getplumber/plumber/commit/3f0c5d900738857d02d9adbdebd5a396ffb85fb4))

## [0.3.97](https://github.com/getplumber/plumber/compare/v0.3.96...v0.3.97) (2026-07-08)


### 🔧 Chores

* **ci:** bump docker/login-action from 4.2.0 to 4.4.0 ([ae7e389](https://github.com/getplumber/plumber/commit/ae7e38900ec45d6fb6ad43b1ce9732f4d5932839))


### 👷 CI/CD

* **release:** pin v0.3.96 refs [skip ci] ([71c411f](https://github.com/getplumber/plumber/commit/71c411f1b351f3e169578faa87e12e90c2a3917a))

## [0.3.96](https://github.com/getplumber/plumber/compare/v0.3.95...v0.3.96) (2026-07-08)


### 🔧 Chores

* **ci:** bump docker/setup-buildx-action from 4.1.0 to 4.2.0 ([1a91876](https://github.com/getplumber/plumber/commit/1a918760d64f9780246d4358b39fddc73560dba1))


### 👷 CI/CD

* **release:** pin v0.3.94 refs [skip ci] ([b682530](https://github.com/getplumber/plumber/commit/b6825301279e905030af84bb25a6c8b63ff4dcbb))
* **release:** pin v0.3.95 refs [skip ci] ([f521eaf](https://github.com/getplumber/plumber/commit/f521eaf69aea4657be89031407e45813f7a92c55))

## [0.3.95](https://github.com/getplumber/plumber/compare/v0.3.94...v0.3.95) (2026-07-08)


### 🔧 Chores

* **ci:** bump docker/build-push-action from 7.2.0 to 7.3.0 ([b5a767b](https://github.com/getplumber/plumber/commit/b5a767b0eefbfcef41b1cb231195a997480045fa))


### 👷 CI/CD

* **release:** pin v0.3.93 refs [skip ci] ([9344075](https://github.com/getplumber/plumber/commit/93440757b463896e276b3c19a930fa9720e5cb8b))

## [0.3.94](https://github.com/getplumber/plumber/compare/v0.3.93...v0.3.94) (2026-07-08)


### 🔧 Chores

* **ci:** bump docker/setup-qemu-action from 4.1.0 to 4.2.0 ([c733df7](https://github.com/getplumber/plumber/commit/c733df7096f009bd5b3047ac951e55a222e3b103))

## [0.3.93](https://github.com/getplumber/plumber/compare/v0.3.92...v0.3.93) (2026-07-08)


### 🔧 Chores

* **deps:** bump github.com/schollz/progressbar/v3 ([93df998](https://github.com/getplumber/plumber/commit/93df99856ae537e1f802b65f6c903203f322d1ca))


### 👷 CI/CD

* **release:** pin v0.3.91 refs [skip ci] ([d562715](https://github.com/getplumber/plumber/commit/d562715497640eaf6332b7d6fb15e91140999b98))
* **release:** pin v0.3.92 refs [skip ci] ([2c39b14](https://github.com/getplumber/plumber/commit/2c39b140460ee42978dec9dd6f7b79800a6079ca))

## [0.3.92](https://github.com/getplumber/plumber/compare/v0.3.91...v0.3.92) (2026-07-08)


### 🔧 Chores

* **ci:** bump github/codeql-action/upload-sarif from 4.36.2 to 4.37.0 ([f2b3e2e](https://github.com/getplumber/plumber/commit/f2b3e2e32fe5d445e2c2fb46ee4c63fe989f109a))

## [0.3.91](https://github.com/getplumber/plumber/compare/v0.3.90...v0.3.91) (2026-07-08)


### 🔧 Chores

* **deps:** bump github.com/open-policy-agent/opa from 1.18.1 to 1.18.2 ([edd7d9a](https://github.com/getplumber/plumber/commit/edd7d9a3396fbfefb0230f84c7a44a6bf00aaf4e))


### 👷 CI/CD

* **release:** pin v0.3.90 refs [skip ci] ([fd41b0e](https://github.com/getplumber/plumber/commit/fd41b0e67d33d2f6557d09d7d089843b0a894775))

## [0.3.90](https://github.com/getplumber/plumber/compare/v0.3.89...v0.3.90) (2026-07-08)


### ✨ Features

* **control:** Ship control 186 workflowMustNotExportEntireSecretsContext ([25881bf](https://github.com/getplumber/plumber/commit/25881bfd844c286244a16cd294ddcd3add85ca6f))


### 👷 CI/CD

* **release:** pin v0.3.89 refs [skip ci] ([cd7a8d3](https://github.com/getplumber/plumber/commit/cd7a8d3138e3d15713cdbcb908d97112f93d95fc))

## [0.3.89](https://github.com/getplumber/plumber/compare/v0.3.88...v0.3.89) (2026-07-07)


### 🐛 Bug Fixes

* **config:** warn when a present local CI config is unreadable ([a099337](https://github.com/getplumber/plumber/commit/a099337ba6230632b9b8975c7d1980d9accbed5f))
* **github:** keep scanning repo artifacts when the workflows dir is rejected ([2a0fcb1](https://github.com/getplumber/plumber/commit/2a0fcb18d70c8190e21f6eb1f341b8e818fdbebf))


### 🔧 Chores

* **config:** bound configuration and CI-config file reads ([aff1f01](https://github.com/getplumber/plumber/commit/aff1f018c1923e08f62c205add7b05a853aa2578))
* **github:** harden workflow and dependabot file collection ([7ccfa4c](https://github.com/getplumber/plumber/commit/7ccfa4ce46672ee3fab3e45fcacf8ebda91b321a))
* **mrcomment:** harden comment text escaping ([52b1985](https://github.com/getplumber/plumber/commit/52b19853c740d635a9c8478c1dbc35280ea91a9b))
* **render:** harden degraded-reason and CI-error output ([2d785b8](https://github.com/getplumber/plumber/commit/2d785b8450178f659fafa139c7f02ca090e2e519))
* **render:** harden verification-warning output ([8179ff6](https://github.com/getplumber/plumber/commit/8179ff61cdb09ac5ce3c6aeeb311e15f3debbdc5))


### 👷 CI/CD

* **release:** pin v0.3.88 refs [skip ci] ([beb8d19](https://github.com/getplumber/plumber/commit/beb8d19655162ae1336eaa176c55f316b87cd2ce))

## [0.3.88](https://github.com/getplumber/plumber/compare/v0.3.87...v0.3.88) (2026-07-06)


### 🐛 Bug Fixes

* **ci:** Fix typo in ci to always rebuild runtime allowing update to layers. Necessary for security updates ([99d9e61](https://github.com/getplumber/plumber/commit/99d9e615fbc91a00bc82f1aeb27f2e3bc73f7e98))


### 👷 CI/CD

* **release:** pin v0.3.87 refs [skip ci] ([4dd1ec3](https://github.com/getplumber/plumber/commit/4dd1ec3e1bd8c3218894f9e311f2b371c30d2b80))

## [0.3.87](https://github.com/getplumber/plumber/compare/v0.3.86...v0.3.87) (2026-07-06)


### 🐛 Bug Fixes

* **collect:** contain local CI-config reads and skip symlinked Dockerfiles ([ef9c275](https://github.com/getplumber/plumber/commit/ef9c2751f9853831e8b208e6cf9e2df1fc7d076f))
* **gitlab:** harden local include resolution ([729e259](https://github.com/getplumber/plumber/commit/729e25937f01a417444b7d00f946bfa046c2d6e1))


### ♻️ Refactoring

* **render:** sanitize repo-derived text and bound resource use ([17ed05e](https://github.com/getplumber/plumber/commit/17ed05eaaca3efc00c6b7092794d1303b4c527c4))
* **score:** resolve the score endpoint from CLI/env only ([0a89351](https://github.com/getplumber/plumber/commit/0a89351c4098d2b2dd639281c7bd5d25810447c2))


### 👷 CI/CD

* **grype:** install pinned grype by checksum, drop scan-action ([a275cdf](https://github.com/getplumber/plumber/commit/a275cdff60a9abe189b5833dbdafbec7ef19124e)), closes [#294](https://github.com/getplumber/plumber/issues/294)
* pin runtime tool installs to immutable versions ([a203b7f](https://github.com/getplumber/plumber/commit/a203b7f1fbd3e2ac4aeaf55c4425cd215a138c1a))
* **release:** pin v0.3.86 refs [skip ci] ([101cd21](https://github.com/getplumber/plumber/commit/101cd2168b4eb5bc5d2944b57f28394f8d536a84))
* **release:** stop persisting credentials in the pin-refs checkout ([8f0f261](https://github.com/getplumber/plumber/commit/8f0f2619b9d725666209c2b42601d8d7ba871fa7)), closes [#293](https://github.com/getplumber/plumber/issues/293)
* **scorecard:** document the action's mutable-image gap ([61c8cdd](https://github.com/getplumber/plumber/commit/61c8cdd59edb8919d1d8ada375c6e21c4e598a59))

## [0.3.86](https://github.com/getplumber/plumber/compare/v0.3.85...v0.3.86) (2026-07-02)


### 🐛 Bug Fixes

* **gitleaks:** disable secret scanning ([e41475e](https://github.com/getplumber/plumber/commit/e41475ec20b10ff7e48dfc3010d5877d97a3dc3e))


### 👷 CI/CD

* **release:** pin v0.3.85 refs [skip ci] ([12df9db](https://github.com/getplumber/plumber/commit/12df9dba94f64e97763943d6583484f0a3a39115))

## [0.3.85](https://github.com/getplumber/plumber/compare/v0.3.84...v0.3.85) (2026-07-02)


### ✨ Features

* **control:** [#185](https://github.com/getplumber/plumber/issues/185) Add Control workflowMustNotWriteUntrustedContentToGitHubEnv ISSUE-207 ([8829586](https://github.com/getplumber/plumber/commit/88295861bde0d1efed6686c63806f35875abc558))


### 🐛 Bug Fixes

* **control:** Cover more of the attack surface ([bcd1076](https://github.com/getplumber/plumber/commit/bcd10767283156242872b043ff20a697a345e7c5))
* **readme:** Documentation about issue-209 ([a0e3e65](https://github.com/getplumber/plumber/commit/a0e3e65899f126f5fa982d93dcff06c3baf1c74a))


### 👷 CI/CD

* **release:** pin v0.3.84 refs [skip ci] ([0b7107f](https://github.com/getplumber/plumber/commit/0b7107f1c598a92c420748b7bc5b4c5df7baaaae))

## [0.3.84](https://github.com/getplumber/plumber/compare/v0.3.83...v0.3.84) (2026-07-02)


### 🐛 Bug Fixes

* **control:** Fix false positive hardcoded job ([15e484c](https://github.com/getplumber/plumber/commit/15e484cbaa3719a3f087082fcd96496ea5743fba))


### 👷 CI/CD

* **release:** pin v0.3.83 refs [skip ci] ([9945938](https://github.com/getplumber/plumber/commit/99459381ea8a9c1e0a0fc7fcbe1e0fb3d48d9bfc))

## [0.3.83](https://github.com/getplumber/plumber/compare/v0.3.82...v0.3.83) (2026-07-01)


### 🔧 Chores

* **ci:** bump actions/attest-build-provenance from 4.1.0 to 4.1.1 ([8e6b863](https://github.com/getplumber/plumber/commit/8e6b863ba3b9b0c6b9367cbee9452815f719af90))


### 👷 CI/CD

* **release:** pin v0.3.82 refs [skip ci] ([4f57fd7](https://github.com/getplumber/plumber/commit/4f57fd70b31a69f065cb5fdcbd099f2412700525))

## [0.3.82](https://github.com/getplumber/plumber/compare/v0.3.81...v0.3.82) (2026-07-01)


### 🔧 Chores

* **ci:** bump actions/setup-go from 6.4.0 to 6.5.0 ([e8fe5cf](https://github.com/getplumber/plumber/commit/e8fe5cfeb9713f817bdddf38851bc72400e13617))


### 👷 CI/CD

* **release:** pin v0.3.81 refs [skip ci] ([471ca8a](https://github.com/getplumber/plumber/commit/471ca8a1aaf6855203abf92bfb0b27dd7a3e12d2))

## [0.3.81](https://github.com/getplumber/plumber/compare/v0.3.80...v0.3.81) (2026-07-01)


### 🔧 Chores

* **deps:** bump github.com/open-policy-agent/opa from 1.17.1 to 1.18.1 ([1784446](https://github.com/getplumber/plumber/commit/17844467720cd8049a826aa031ba533a1a3af58b))


### 👷 CI/CD

* **release:** pin v0.3.80 refs [skip ci] ([f73828f](https://github.com/getplumber/plumber/commit/f73828fa3649871af0f14f2cae53aa17c581d702))

## [0.3.80](https://github.com/getplumber/plumber/compare/v0.3.79...v0.3.80) (2026-07-01)


### ✨ Features

* **config:** trust getplumber/plumber action in default authorized sources ([f883131](https://github.com/getplumber/plumber/commit/f88313181a0215b3a6bd0630ccf0dc6e5df5d671))


### 👷 CI/CD

* **release:** pin v0.3.79 refs [skip ci] ([42ed1c5](https://github.com/getplumber/plumber/commit/42ed1c5bf24a7b2e0859bdf30aeab89a5ab2e91f))

## [0.3.79](https://github.com/getplumber/plumber/compare/v0.3.78...v0.3.79) (2026-06-29)


### 🔧 Chores

* **action:** revert GitHub Action name to "Plumber Score" ([7c4ce7e](https://github.com/getplumber/plumber/commit/7c4ce7eba58c5b30203892700247d2f4fb1de9b9))


### 👷 CI/CD

* **release:** pin v0.3.78 refs [skip ci] ([ae540c6](https://github.com/getplumber/plumber/commit/ae540c6651b469f8f409c009f1b4ab7cf6939e93))

## [0.3.78](https://github.com/getplumber/plumber/compare/v0.3.77...v0.3.78) (2026-06-29)


### 🔧 Chores

* **action:** rename GitHub Action to "Plumber Security" ([044b9c6](https://github.com/getplumber/plumber/commit/044b9c641cdc9512081cfa1644b11fa93314b367))


### 👷 CI/CD

* **release:** pin v0.3.77 refs [skip ci] ([60f574c](https://github.com/getplumber/plumber/commit/60f574c11b70dce9670548a8cf0f4ef7b5a6572b))

## [0.3.77](https://github.com/getplumber/plumber/compare/v0.3.76...v0.3.77) (2026-06-29)


### 🔧 Chores

* **action:** rename GitHub Action to "Plumber" ([1f315d6](https://github.com/getplumber/plumber/commit/1f315d634be146e0efeaf0496b2533c5cf60ad37))


### 📚 Documentation

* **readme:** update doc links for getplumber.io docs restructuring ([bb11d13](https://github.com/getplumber/plumber/commit/bb11d139091551ed113bb14549b71dff8055dbbc)), closes [#199](https://github.com/getplumber/plumber/issues/199)


### 👷 CI/CD

* align self-scan workflow/job names to 'Plumber' ([371344e](https://github.com/getplumber/plumber/commit/371344ee63c840f17d6ff35001d273eacc2f2de7))
* **release:** pin v0.3.76 refs [skip ci] ([9c53473](https://github.com/getplumber/plumber/commit/9c534733f4cdbb78c8070b63567f277628066b90))

## [0.3.76](https://github.com/getplumber/plumber/compare/v0.3.75...v0.3.76) (2026-06-26)


### 🔧 Chores

* **score:** show the badge nudge in CI too and simplify its wording ([ac4111a](https://github.com/getplumber/plumber/commit/ac4111aa6c831c73cb30f468438d23b9bd6d809c))


### 📚 Documentation

* **readme:** add support contact tech@getplumber.io ([db3aba4](https://github.com/getplumber/plumber/commit/db3aba4327448877340c8228634c880a5bb6a26e))
* **readme:** security framing, drop 'compliance' wording ([a8b873a](https://github.com/getplumber/plumber/commit/a8b873af460c42823a44e2ccc833c268b66dbe1c))


### 👷 CI/CD

* **release:** pin v0.3.75 refs [skip ci] ([d79c2e9](https://github.com/getplumber/plumber/commit/d79c2e9b2a0eceabf87052c4298f0b616de0119d))

## [0.3.75](https://github.com/getplumber/plumber/compare/v0.3.74...v0.3.75) (2026-06-26)


### 🐛 Bug Fixes

* **action:** default points breakdown (beta) off ([06d3628](https://github.com/getplumber/plumber/commit/06d3628d1d94481a436aab0d45bd3410cb8a4473))
* **score:** skip push when the scan targets a foreign repo ([627129d](https://github.com/getplumber/plumber/commit/627129db5f3301a82d37787232421dc6d1b87756))


### ✅ Tests

* **score:** assert disabled score-push never publishes ([71d9589](https://github.com/getplumber/plumber/commit/71d9589dbc7452ed1254ec72c0048a9a42fa0d5d))


### 👷 CI/CD

* **release:** pin v0.3.74 refs [skip ci] ([b147582](https://github.com/getplumber/plumber/commit/b147582378568fe285ad487810c1f2549558df88))

## [0.3.74](https://github.com/getplumber/plumber/compare/v0.3.73...v0.3.74) (2026-06-26)


### ✨ Features

* add opt-in to push results on score.getplumber.io from CI ([175fc8c](https://github.com/getplumber/plumber/commit/175fc8c85146ccf4a87424f4feadb37247a14fd1))


### 🐛 Bug Fixes

* **build:** rebuild the runtime layer every release so apk upgrade ships current OS security fixes ([83eff9b](https://github.com/getplumber/plumber/commit/83eff9bf0f77040d645dd3e604ed32ba51e71542))


### 🔧 Chores

* **action:** rename Marketplace action to "Plumber Score" ([0fc9e8d](https://github.com/getplumber/plumber/commit/0fc9e8d2a60e8b10f3b1ebae5e6c89219d2a1203))


### 👷 CI/CD

* **release:** pin v0.3.73 refs [skip ci] ([1012f9c](https://github.com/getplumber/plumber/commit/1012f9c83589e7b23470eeaa01c79a39aebab2f6))

## [0.3.73](https://github.com/getplumber/plumber/compare/v0.3.72...v0.3.73) (2026-06-25)


### 🐛 Bug Fixes

* **ci:** Symlink the binary unto path inside the docker image so that it can run from anywhere ([94728a5](https://github.com/getplumber/plumber/commit/94728a50dac172c021393d66538eafe653be0770))


### 👷 CI/CD

* **release:** pin v0.3.72 refs [skip ci] ([8aba973](https://github.com/getplumber/plumber/commit/8aba973ea51820a2001d4171eaabe9cd0e1d1339))

## [0.3.72](https://github.com/getplumber/plumber/compare/v0.3.71...v0.3.72) (2026-06-25)


### 🐛 Bug Fixes

* **control:** Fix new control's (externalRefsMustNotCollide) schema and issue ([c5364bd](https://github.com/getplumber/plumber/commit/c5364bdd1a26c069395eb1f434ac002c7ee7ff0c))


### 👷 CI/CD

* **release:** pin v0.3.71 refs [skip ci] ([81b8ea2](https://github.com/getplumber/plumber/commit/81b8ea29b253131db36f07382a2d3e1ec66997f6))

## [0.3.71](https://github.com/getplumber/plumber/compare/v0.3.70...v0.3.71) (2026-06-24)


### 🔧 Chores

* **ci:** bump actions/checkout from 6.0.3 to 7.0.0 ([b9ad7a3](https://github.com/getplumber/plumber/commit/b9ad7a350370f9129652119b8e1682a8cb5f9385))
* **ci:** Fix trigger ci ([0641e69](https://github.com/getplumber/plumber/commit/0641e69b0064470e507f0d579c524df1b604fd70))


### 👷 CI/CD

* **release:** pin v0.3.70 refs [skip ci] ([18a8265](https://github.com/getplumber/plumber/commit/18a82651361aae6b23a12694d5954fef28569bd9))

## [0.3.70](https://github.com/getplumber/plumber/compare/v0.3.69...v0.3.70) (2026-06-22)


### ✨ Features

* **controls:** Issue-184. Add controls for github and gitlab that detect if actions/components versions also exist as branches, causing confusion ([da6d2c4](https://github.com/getplumber/plumber/commit/da6d2c4bcbdc8dea3288a010266a87e2f081de19))


### 👷 CI/CD

* **release:** pin v0.3.69 refs [skip ci] ([d617406](https://github.com/getplumber/plumber/commit/d617406ae6961cda533f27784fb17504d40790e0))

## [0.3.69](https://github.com/getplumber/plumber/compare/v0.3.68...v0.3.69) (2026-06-22)


### 🐛 Bug Fixes

* **template:** avoid circular GITLAB_TOKEN/PLUMBER_TOKEN reference ([d78e21e](https://github.com/getplumber/plumber/commit/d78e21ea3b588c604c46d1fffb198e4584df4217))


### 👷 CI/CD

* **release:** add all commit type in release notes ([db81766](https://github.com/getplumber/plumber/commit/db81766e0ab08a47f0cddf800d7b336368659b5d))
* **release:** pin v0.3.68 refs [skip ci] ([67fe2fc](https://github.com/getplumber/plumber/commit/67fe2fc08a3a8308b7712ceda1c9f60451b38de1))

## [0.3.68](https://github.com/getplumber/plumber/compare/v0.3.67...v0.3.68) (2026-06-19)

## [0.3.67](https://github.com/getplumber/plumber/compare/v0.3.66...v0.3.67) (2026-06-19)

## [0.3.66](https://github.com/getplumber/plumber/compare/v0.3.65...v0.3.66) (2026-06-19)

## [0.3.65](https://github.com/getplumber/plumber/compare/v0.3.64...v0.3.65) (2026-06-19)


### ♻️ Refactoring

* **provider:** add provider abstraction, dissolve collector into gitlab/github ([c309d1d](https://github.com/getplumber/plumber/commit/c309d1ddca2622a1f360b05c6b71e79f55e136fd))

## [0.3.64](https://github.com/getplumber/plumber/compare/v0.3.62...v0.3.64) (2026-06-18)


### ✨ Features

* **analyze,template:** add verbose env var and simplify CI template via env var delegation ([742487f](https://github.com/getplumber/plumber/commit/742487fd11d878c81269bec042de893ac6e43f35))
* **analyze:** support environment variables ([cd47fcd](https://github.com/getplumber/plumber/commit/cd47fcd329d85a4f9f346bc16c72e1fb911cec42))


### 🐛 Bug Fixes

* **analyze:** document env vars and cover fallbacks with tests ([3a659f9](https://github.com/getplumber/plumber/commit/3a659f90e591b108ac0fedab33502a1e4dd7d7a6))
* **lint:** replace spaces by tabs (gofmt) ([5a84933](https://github.com/getplumber/plumber/commit/5a849333836581b6ea2e0f91677125a9b1afd67b))

## [0.3.62](https://github.com/getplumber/plumber/compare/v0.3.61...v0.3.62) (2026-06-17)


### ✨ Features

* **control:** add githubActionMustComeFromAuthorizedSources (ISSUE-713) ([74d60c6](https://github.com/getplumber/plumber/commit/74d60c64f8ffe1ff8103d419489cde736202ec34)), closes [#253](https://github.com/getplumber/plumber/issues/253)

## [0.3.61](https://github.com/getplumber/plumber/compare/v0.3.60...v0.3.61) (2026-06-17)


### 🐛 Bug Fixes

* **wizard:** Make platform selection in wizard cleaner ([2987afb](https://github.com/getplumber/plumber/commit/2987afb95ee2d7cf53571cdfc741f03589105029))

## [0.3.60](https://github.com/getplumber/plumber/compare/v0.3.59...v0.3.60) (2026-06-15)


### 🐛 Bug Fixes

* **control:** Issue [#156](https://github.com/getplumber/plumber/issues/156) - Outdated Includes ([00d6866](https://github.com/getplumber/plumber/commit/00d68664e1d3542f82cbf57f92d3790240087fda))

## [0.3.59](https://github.com/getplumber/plumber/compare/v0.3.58...v0.3.59) (2026-06-15)


### 🐛 Bug Fixes

* **control:** Add missing pullRequestTargetHeadCheckoutResult and correctly count workflowsWithDangerousTrigger in reports ([4e73959](https://github.com/getplumber/plumber/commit/4e7395978aef1ffcd62e1265e4ac0520c7150b7b))

## [0.3.58](https://github.com/getplumber/plumber/compare/v0.3.57...v0.3.58) (2026-06-12)


### 🐛 Bug Fixes

* **control:** Fix false positives in issue 207 ([3a471ba](https://github.com/getplumber/plumber/commit/3a471ba59f14a84feccd700637fb3557b7b1514e))

## [0.3.57](https://github.com/getplumber/plumber/compare/v0.3.56...v0.3.57) (2026-06-12)


### 🐛 Bug Fixes

* **analysis:** Issue [#220](https://github.com/getplumber/plumber/issues/220) - Make data collection on github and gitlab more robust to network and fetch failures and render them in a UX friendly way ([650b13a](https://github.com/getplumber/plumber/commit/650b13a1f55ee3b25cc7fd94ebb4e6b3c854ffdf))

## [0.3.56](https://github.com/getplumber/plumber/compare/v0.3.55...v0.3.56) (2026-06-10)


### 🐛 Bug Fixes

* **control:** ISSUE-411 false positive when piping a local variable into an interpreter (echo "$VAR" | python3). Issue [#236](https://github.com/getplumber/plumber/issues/236) ([201755d](https://github.com/getplumber/plumber/commit/201755d2c71d1dba599280d0ff4c70f906bbf3fb))

## [0.3.55](https://github.com/getplumber/plumber/compare/v0.3.54...v0.3.55) (2026-06-10)


### 🐛 Bug Fixes

* **control:** Align dangerous-trigger metric with rule events and de-duplicate findings per job. Issue [#235](https://github.com/getplumber/plumber/issues/235) ([51e4c01](https://github.com/getplumber/plumber/commit/51e4c01c9433f86e861a660d729b2cd45e68789c))

## [0.3.54](https://github.com/getplumber/plumber/compare/v0.3.53...v0.3.54) (2026-06-10)


### 🐛 Bug Fixes

* **control:** Recognize safe dangerous triggers through protective mechanis such as psuh events and author association list. Issue [#235](https://github.com/getplumber/plumber/issues/235) ([7aea20e](https://github.com/getplumber/plumber/commit/7aea20ebd910a671ff392ec001ad599fa107b109))

## [0.3.53](https://github.com/getplumber/plumber/compare/v0.3.52...v0.3.53) (2026-06-10)


### 🐛 Bug Fixes

* **analysis:** Display clear error when fetching remote branch that doesnt exist ([9f15e31](https://github.com/getplumber/plumber/commit/9f15e31c95221e5d8433901994d824d58ec2b855))

## [0.3.52](https://github.com/getplumber/plumber/compare/v0.3.51...v0.3.52) (2026-06-10)


### ✨ Features

* **score:** Enforce --score always. Always make it so that this automatically uses this for the plumber compliance badge and mr comments ([809685a](https://github.com/getplumber/plumber/commit/809685a8261300262446137dda1dcc0bfdc77c32))

## [0.3.51](https://github.com/getplumber/plumber/compare/v0.3.50...v0.3.51) (2026-06-08)


### ✨ Features

* **gh:** Make data collector retry fetching tags with no auth if auth gets blocked + allow users to provide a metadata token to be used (a pat) ([dd65ebc](https://github.com/getplumber/plumber/commit/dd65ebc7d50dc0ea63f4b524b502bf6613ca3b5d))


### 🐛 Bug Fixes

* **ctrl:** False positive when using moving tags ([84b4a8f](https://github.com/getplumber/plumber/commit/84b4a8fd11ebde36a10dd6b107d15031a3ca635a))

## [0.3.50](https://github.com/getplumber/plumber/compare/v0.3.49...v0.3.50) (2026-06-04)

## [0.3.49](https://github.com/getplumber/plumber/compare/v0.3.48...v0.3.49) (2026-06-04)

## [0.3.48](https://github.com/getplumber/plumber/compare/v0.3.47...v0.3.48) (2026-06-04)

## [0.3.47](https://github.com/getplumber/plumber/compare/v0.3.46...v0.3.47) (2026-06-04)


### 🐛 Bug Fixes

* **docker:** Update docker image ([3b7bcfd](https://github.com/getplumber/plumber/commit/3b7bcfd7309b2118bce0f7b37e89d4b21def25c1))

## [0.3.46](https://github.com/getplumber/plumber/compare/v0.3.45...v0.3.46) (2026-06-04)

## [0.3.45](https://github.com/getplumber/plumber/compare/v0.3.44...v0.3.45) (2026-06-04)


### 🐛 Bug Fixes

* **component:** space separated inputs are now supported ([d1c90c7](https://github.com/getplumber/plumber/commit/d1c90c7121ef3e0a3ca1ad13c6b01589b69eef3f))

## [0.3.44](https://github.com/getplumber/plumber/compare/v0.3.43...v0.3.44) (2026-06-04)

## [0.3.43](https://github.com/getplumber/plumber/compare/v0.3.42...v0.3.43) (2026-06-03)


### 🐛 Bug Fixes

* **analysis:** handle multi-document YAML (spec: block) in CI config parsing ([b467b60](https://github.com/getplumber/plumber/commit/b467b608e7ab076344d82fc7e95da28f92452909))
* **parser:** Fix missing entries un unmarshal ([b2563a4](https://github.com/getplumber/plumber/commit/b2563a45b601601cc078588b00c490de44f043c9))

## [0.3.42](https://github.com/getplumber/plumber/compare/v0.3.41...v0.3.42) (2026-06-03)


### 🐛 Bug Fixes

* **controls:** Correct bug mixing up 301 and 309 ([2ef64fe](https://github.com/getplumber/plumber/commit/2ef64fe210be8e14e9787b0d30a343e8d383e9ab))

## [0.3.41](https://github.com/getplumber/plumber/compare/v0.3.40...v0.3.41) (2026-06-03)


### 🐛 Bug Fixes

* **ci:** Update toolchain in ci ([3a4e209](https://github.com/getplumber/plumber/commit/3a4e2099568246cf499ac3cd4a2ced15b55ea3a4))

## [0.3.40](https://github.com/getplumber/plumber/compare/v0.3.39...v0.3.40) (2026-06-03)


### 🐛 Bug Fixes

* **ci:** Update toolchain ([bd5205c](https://github.com/getplumber/plumber/commit/bd5205c1508d488d44d80ef5bb029f46d1b34f30))

## [0.3.39](https://github.com/getplumber/plumber/compare/v0.3.38...v0.3.39) (2026-06-03)


### ✨ Features

* **controls:** add pipeline secret detection via gitleaks (ISSUE-309) ([f902934](https://github.com/getplumber/plumber/commit/f90293451e6b0a03b07e6a3db1c7b1b574ea689f))


### 🐛 Bug Fixes

* **control:** Fixed and tested implementation for gitleaks ([d8170d4](https://github.com/getplumber/plumber/commit/d8170d4682f0943c59a4bf992f57ecd41658a31b))

## [0.3.38](https://github.com/getplumber/plumber/compare/v0.3.37...v0.3.38) (2026-06-02)


### ✨ Features

* **docs:** Fix typos ([251bc47](https://github.com/getplumber/plumber/commit/251bc47d6ae12fbc8f652aab4fb49f60969df91d))

## [0.3.37](https://github.com/getplumber/plumber/compare/v0.3.36...v0.3.37) (2026-06-02)


### ✨ Features

* **docs:** Simplify doc ([48859f1](https://github.com/getplumber/plumber/commit/48859f19afe18a4c24ecca9197945750b1d769a4))

## [0.3.36](https://github.com/getplumber/plumber/compare/v0.3.35...v0.3.36) (2026-06-02)

## [0.3.35](https://github.com/getplumber/plumber/compare/v0.3.34...v0.3.35) (2026-06-02)

## [0.3.34](https://github.com/getplumber/plumber/compare/v0.3.33...v0.3.34) (2026-06-02)

## [0.3.33](https://github.com/getplumber/plumber/compare/v0.3.32...v0.3.33) (2026-06-02)


### ✨ Features

* **controls:** ship pull-request-target-with-head-checkout (ISSUE-804) ([54e1162](https://github.com/getplumber/plumber/commit/54e11626c4bf5240d67ed4ef91a22629076ec016)), closes [#181](https://github.com/getplumber/plumber/issues/181)


### 🐛 Bug Fixes

* **controls:** Prevent duplicaiton with existing 802 issue for workflow ([a4a19a1](https://github.com/getplumber/plumber/commit/a4a19a1a3ff319999d7ae258f57fc35f73ff1c0f))

## [0.3.32](https://github.com/getplumber/plumber/compare/v0.3.31...v0.3.32) (2026-06-02)

## [0.3.31](https://github.com/getplumber/plumber/compare/v0.3.30...v0.3.31) (2026-06-02)

## [0.3.30](https://github.com/getplumber/plumber/compare/v0.3.29...v0.3.30) (2026-06-02)

## [0.3.29](https://github.com/getplumber/plumber/compare/v0.3.28...v0.3.29) (2026-06-01)


### 🐛 Bug Fixes

* **collector:** fold Docker Hub registry-host aliases to docker.io ([9df2679](https://github.com/getplumber/plumber/commit/9df26799f81349dfdce00dc5582f98b6063e2b87))

## [0.3.28](https://github.com/getplumber/plumber/compare/v0.3.27...v0.3.28) (2026-06-01)


### 🐛 Bug Fixes

* **controls:** scope ISSUE-411 trustedUrls to the curl/wget fetch target ([3541e75](https://github.com/getplumber/plumber/commit/3541e75507e0c9803b11b31b2417b20d9594234d)), closes [#214](https://github.com/getplumber/plumber/issues/214)
* **controls:** trustedUrls bare-hostname matching and partial semver false positives ([a7975cd](https://github.com/getplumber/plumber/commit/a7975cd7986fa28a0743ed6d8f2d3635b15f6cd0))

## [0.3.27](https://github.com/getplumber/plumber/compare/v0.3.26...v0.3.27) (2026-05-26)


### 🐛 Bug Fixes

* **control:** Fix bug in counting unpinned ([6401984](https://github.com/getplumber/plumber/commit/640198467b6c8f53d67cb9d173829eefa91d63dc))

## [0.3.26](https://github.com/getplumber/plumber/compare/v0.3.25...v0.3.26) (2026-05-26)


### ✨ Features

* **controls:** Implement pipelineMustNotExecuteUnverifiedScripts for github and cover a wider range such as the megalodon attack ([efcb8a7](https://github.com/getplumber/plumber/commit/efcb8a73c8b9c7931db5fe30403d50b56109371d))
* **reporting:** clickable source links in every output ([3b10260](https://github.com/getplumber/plumber/commit/3b102603282d20dbf93348d93ffd83b07f7c8327))

## [0.3.25](https://github.com/getplumber/plumber/compare/v0.3.24...v0.3.25) (2026-05-25)


### 🐛 Bug Fixes

* **controls:** treat moving major tags as a version span in advisory filter ([148bab8](https://github.com/getplumber/plumber/commit/148bab81f5691c6dc901de7718a82a9a29c0ecf6)), closes [#180](https://github.com/getplumber/plumber/issues/180) [#195](https://github.com/getplumber/plumber/issues/195)

## [0.3.24](https://github.com/getplumber/plumber/compare/v0.3.23...v0.3.24) (2026-05-25)


### 🐛 Bug Fixes

* **controls:** scope dangerous-triggers to exploitable cases ([af25ee0](https://github.com/getplumber/plumber/commit/af25ee0f1f339a2029bc0bfb385daecc4f83ee61)), closes [#192](https://github.com/getplumber/plumber/issues/192)

## [0.3.23](https://github.com/getplumber/plumber/compare/v0.3.22...v0.3.23) (2026-05-25)


### 🐛 Bug Fixes

* **controls:** scope template-injection to free-text github fields ([fcfbc05](https://github.com/getplumber/plumber/commit/fcfbc0585154369e1393716f7f930ef01618b5bd)), closes [#191](https://github.com/getplumber/plumber/issues/191)

## [0.3.22](https://github.com/getplumber/plumber/compare/v0.3.21...v0.3.22) (2026-05-25)


### 🐛 Bug Fixes

* **controls:** resolve SHA-pinned action refs in advisory filter ([43484a1](https://github.com/getplumber/plumber/commit/43484a160c718048e744908b80e7af7ec8042f9f)), closes [#179](https://github.com/getplumber/plumber/issues/179)

## [0.3.21](https://github.com/getplumber/plumber/compare/v0.3.20...v0.3.21) (2026-05-25)


### ✨ Features

* **init:** Interactive configuration generation when no config file ([5dd70c9](https://github.com/getplumber/plumber/commit/5dd70c91b1ec91e0c5471fa603a7fe0274446b49))

## [0.3.20](https://github.com/getplumber/plumber/compare/v0.3.19...v0.3.20) (2026-05-25)


### 🐛 Bug Fixes

* **ci:** Fix gitlab sast description ([c572607](https://github.com/getplumber/plumber/commit/c572607603f7fa372adb56af879cae7623037c09))

## [0.3.19](https://github.com/getplumber/plumber/compare/v0.3.18...v0.3.19) (2026-05-25)


### ✨ Features

* **action:** Update action documentation to stop conflict with existing name ([4401339](https://github.com/getplumber/plumber/commit/4401339a6e13a512de835a8bc9d8ef4355f732d0))

## [0.3.18](https://github.com/getplumber/plumber/compare/v0.3.17...v0.3.18) (2026-05-25)


### ✨ Features

* **action:** Update action documentation ([ce01848](https://github.com/getplumber/plumber/commit/ce0184848f0632fd927c8db780413b6dd0e76611))

## [0.3.17](https://github.com/getplumber/plumber/compare/v0.3.16...v0.3.17) (2026-05-22)


### 🐛 Bug Fixes

* improve GHES detection and add --provider flag ([#177](https://github.com/getplumber/plumber/issues/177)) ([e6779c5](https://github.com/getplumber/plumber/commit/e6779c54300191415544cdf6cb799db3bd1e8018))

## [0.3.16](https://github.com/getplumber/plumber/compare/v0.3.15...v0.3.16) (2026-05-22)

## [0.3.15](https://github.com/getplumber/plumber/compare/v0.3.14...v0.3.15) (2026-05-22)


### 🐛 Bug Fixes

* **sarif:** Not outputting correctly if only repo settings were bad ([d2fecc9](https://github.com/getplumber/plumber/commit/d2fecc9248c7e60e67ef2ff29a757d350632cd94))

## [0.3.14](https://github.com/getplumber/plumber/compare/v0.3.13...v0.3.14) (2026-05-22)


### 🐛 Bug Fixes

* **vulns:** Update some go deps ([760ae4d](https://github.com/getplumber/plumber/commit/760ae4d2e73c376507c9b505d932fb3d079757e6))

## [0.3.13](https://github.com/getplumber/plumber/compare/v0.3.12...v0.3.13) (2026-05-22)

## [0.3.12](https://github.com/getplumber/plumber/compare/v0.3.11...v0.3.12) (2026-05-22)


### ✨ Features

* **ci:** Automate version updates ([8a6f6df](https://github.com/getplumber/plumber/commit/8a6f6df29ea1977ed2621586aecff04d0b098a4e))

## [0.3.11](https://github.com/getplumber/plumber/compare/v0.3.10...v0.3.11) (2026-05-22)


### ✨ Features

* **aciton:** Pass token to CI and score point ([c9fe9a5](https://github.com/getplumber/plumber/commit/c9fe9a5bdb0f014d97f173b83383112b2adb4ba6))

## [0.3.10](https://github.com/getplumber/plumber/compare/v0.3.9...v0.3.10) (2026-05-21)


### ✨ Features

* **ci:** Add Github Action + SARIF format + GLSAST ([599125c](https://github.com/getplumber/plumber/commit/599125c23e6656ddbaf01234b0d72b17bc9d0f25))

## [0.3.9](https://github.com/getplumber/plumber/compare/v0.3.8...v0.3.9) (2026-05-21)


### ✨ Features

* **init:** Fix wizard to make it compatible with github ([bf49ae2](https://github.com/getplumber/plumber/commit/bf49ae24f90bd52ae58e6a2d8d491e77a8026101))

## [0.3.8](https://github.com/getplumber/plumber/compare/v0.3.7...v0.3.8) (2026-05-21)

## [0.3.7](https://github.com/getplumber/plumber/compare/v0.3.6...v0.3.7) (2026-05-21)


### 🐛 Bug Fixes

* **terminal:** Fix colors ([5a7637b](https://github.com/getplumber/plumber/commit/5a7637b956704ef4181ddb4312903b0f5323cbbb))

## [0.3.6](https://github.com/getplumber/plumber/compare/v0.3.5...v0.3.6) (2026-05-21)

## [0.3.5](https://github.com/getplumber/plumber/compare/v0.3.4...v0.3.5) (2026-05-21)

## [0.3.4](https://github.com/getplumber/plumber/compare/v0.3.3...v0.3.4) (2026-05-21)

## [0.3.3](https://github.com/getplumber/plumber/compare/v0.3.2...v0.3.3) (2026-05-21)

## [0.3.2](https://github.com/getplumber/plumber/compare/v0.3.1...v0.3.2) (2026-05-21)


### 🐛 Bug Fixes

* **config:** Generate correct msg in plumber config generate ([f7cda10](https://github.com/getplumber/plumber/commit/f7cda10664119d058d3baf904ffa7161fcf36f4c))

## [0.3.1](https://github.com/getplumber/plumber/compare/v0.3.0...v0.3.1) (2026-05-21)


### 🐛 Bug Fixes

* **ci:** remove ci testing vlaues ([fb7d2e5](https://github.com/getplumber/plumber/commit/fb7d2e5b7a9a5b50e40a0f285f5154ff1961ac8e))

## [0.3.0](https://github.com/getplumber/plumber/compare/v0.2.22...v0.3.0) (2026-05-20)


### ⚠ BREAKING CHANGES

* **config:** .plumber.yaml schema is now per-provider. Existing
v1 files keep working with a deprecation warning; run
`plumber config migrate` to upgrade on disk.

Update .plumber.yaml from the flat top-level controls: block (legacy v1)
to a per-provider layout where each control lives under gitlab.controls:
or github.controls:. Same control name, different values per platform:
the trusted-registry list on GitLab is registry.gitlab.com/..., on
GitHub it's ghcr.io/<org>/..., and there was no way to express that
before. v2 fixes it.

Schema:
- version: "2.0" = current per-provider schema. version: "1.0" =
  legacy flat schema (auto-converted in memory at load time, with a
  deprecation warning).
- Add ProviderConfig / AuthConfig types; PlumberConfig now carries
  GitLab/GitHub fields and a ControlsFor(provider) helper.
- LoadPlumberConfig detects v1 vs v2 by structural inspection, runs
  convertV1ToV2 for legacy files, rejects unsupported version values,
  and scans the raw YAML for the deprecated engine: key (warning
  only — the field is gone from the struct).
- ValidateKnownKeys handles both v1 (controls.X.subkey) and v2
  (gitlab.controls.X.subkey, github.controls.X.subkey) paths.

Migration tooling:
- Add `plumber config migrate` subcommand. Rewrites a v1 .plumber.yaml
  into v2 on disk, preserving comments via the yaml.v3 node API.
  Default writes <input>.v2; --in-place overwrites with a .bak backup.
  No-op on already-v2 files. Refuses to migrate mixed v1+v2 files
  (top-level controls AND a gitlab.controls already present); the user
  resolves manually.

Caller migration:
- cmd/legacy_json.go, cmd/render_details.go, cmd/init.go,
  control/task.go (evaluatePolicies now takes a provider arg),
  control/task_github.go, control/catalog.go (GitLabControls,
  FilterFindingsByEnabledControls, DisabledControlNames take
  *ControlsConfig directly) — all rewired to read through
  ControlsFor("gitlab"|"github") so each provider sees its own values.
- 14 legacy getter methods on PlumberConfig
  (GetBranchMustBeProtectedConfig, etc.) updated to read from the v2
  location. The branch-protection one was gating the collector —
  without this fix, branch findings silently disappeared on real
  GitLab pipelines.

Side-quest fix that surfaced during validation:
- policies/security_jobs_weakened.rego — _weakening_reason(job) was a
  function with three := bodies that could each return a different
  string for the same job. Real-world pipelines triggering two of them
  at once (e.g. when:manual at job level AND a rules: override) hit
  Rego's eval_conflict_error and the engine returned zero findings.
  Each weakening signal is now its own deny rule; Rego set semantics
  allows multiple findings per job naturally. New regression test
  TestIssue410_MultipleWeakeningsOnOneJob.

Default config:
- .plumber.yaml updated to v2 shape with version: "2.0".

Docs:
- New docs/plumber-yaml-v2-migration.md: 30-second migration, before/
  after, rationale, backward-compat, anchors for shared values, edge
  cases, deprecation timeline, manual cookbook.
- Replace the README "Multi-provider configuration (roadmap)"
  subsection with a real "Multi-provider configuration" section
  showing v2 example, anchor pattern, and a link to the migration
  guide.

### ✨ Features

* **analysis:** Rego/OPA engine with GitHub provider and GitLab parity ([c487121](https://github.com/getplumber/plumber/commit/c48712114e5b2d3a222697c5a3af263c97f80284)), closes [#148](https://github.com/getplumber/plumber/issues/148) [#148](https://github.com/getplumber/plumber/issues/148)
* **config:** per-provider YAML schema (v2.0); plumber config migrate; docs ([bf84cfd](https://github.com/getplumber/plumber/commit/bf84cfd462afce54d469f9f7c9ae3b5597d20e88))
* **controls:** add workflowMustIncludeRequiredActions; fix includes count ([8d262f8](https://github.com/getplumber/plumber/commit/8d262f821d49851e62b7188c3c573c3d5ea6fe59))
* **controls:** ISSUE-203 GitHub hardening — expression env + $GITHUB_ENV script writes (all critical) ([c85c1ab](https://github.com/getplumber/plumber/commit/c85c1abc6dfe8f4df6dbb7dbf41bd4eb50381086))
* **controls:** ship 4 GitHub controls + fix 2 collector caveats ([3b903ef](https://github.com/getplumber/plumber/commit/3b903ef48d8f6ef9cd86159ebbb751bf7fc5dce9))
* **github:** bench-list gating + GitLab-semantic parity + GHES URL ([b5e4293](https://github.com/getplumber/plumber/commit/b5e429340c495b7bd425af35aa2f9719aff504b0))
* **github:** branchMustBeProtected — first project-governance control ([4200bf1](https://github.com/getplumber/plumber/commit/4200bf12ded9359563609ce880a494a33d45f8d9))
* **github:** close the GitHub-side gaps — wizard, artifacts, filters, parity ([2d49870](https://github.com/getplumber/plumber/commit/2d498708e2f641f1ac02b750b6b8edf875bccd54))
* **github:** honest auth UX — preflight banner + postflight skipped markers ([c033cdb](https://github.com/getplumber/plumber/commit/c033cdb0f0ee04a00ef7b379783b894a5b531ac1))
* **github:** per-control parity output + skip API when no consumer ships ([da2d8a7](https://github.com/getplumber/plumber/commit/da2d8a7fe60e0b64e284c900cdcba5a2b758f43c))
* **github:** upstream fetch via --github-url + --project (parity with GitLab) ([5dca4f5](https://github.com/getplumber/plumber/commit/5dca4f550beb429893d0f917cfb983c1a3790076))


### 🐛 Bug Fixes

* **artifact:** Correctly display outputs ([53f5df8](https://github.com/getplumber/plumber/commit/53f5df809b02fb8811aad5c565269292b62d8a1e))
* **artifact:** Flatten rego output from findings to root ([5790964](https://github.com/getplumber/plumber/commit/5790964a497adf9eb680475dcc1331ca9a6c61e9))
* **comments:** Copilot comments ([d928465](https://github.com/getplumber/plumber/commit/d928465eccd3a420e61ca8ee7e35a0fd5051c719))
* **control:** Job variables override should not only detect user-overridden sensitive variables ([a6dd96f](https://github.com/getplumber/plumber/commit/a6dd96f346d10f6b5095c029a5c3c3ae283d826d))
* **ctrls:** Rename issue codes ([b21942c](https://github.com/getplumber/plumber/commit/b21942c7afdd7726e0fa762f29d89e7333a5e9d7))
* **dockerfile:** Fix image and disable automatic creation of cli ([372620e](https://github.com/getplumber/plumber/commit/372620e9e5797554d729fc474deaa820af3faec3))
* **github:** branch-protection accuracy + issue [#158](https://github.com/getplumber/plumber/issues/158) ([1da1d63](https://github.com/getplumber/plumber/commit/1da1d63dbb3b201f96cd4ef4d81cb252fbaf833d))
* **github:** branchMustBeProtected — populate defaultBranch + drop access-level mapping ([1ef4533](https://github.com/getplumber/plumber/commit/1ef4533649e3ac2652cc83a75253845620097d07))
* **github:** Fix sha bugs in github integration ([ae08ae8](https://github.com/getplumber/plumber/commit/ae08ae8af7d7e0ceba203510e5a8ed9056fbec0c))
* **github:** live progress + skip out-of-scope branches in protection fetch ([74e2f66](https://github.com/getplumber/plumber/commit/74e2f66b6d6030f0a8ba37ad26812ffaf3ef5018))
* **issues:** Update links to new issues doc ([e1d01fc](https://github.com/getplumber/plumber/commit/e1d01fc7de86756576cffa333e331ba16cbacd78))
* **test:** Add missing test files) ([1637920](https://github.com/getplumber/plumber/commit/163792078e6622b0544f5e2519dd02d17fb4266d))
* **test:** Fix test to include new workflow control ([c2e5f6a](https://github.com/getplumber/plumber/commit/c2e5f6a8daa93524f52803fa3d33a56534db42ba))

## [0.2.22](https://github.com/getplumber/plumber/compare/v0.2.21...v0.2.22) (2026-05-01)


### ✨ Features

* **scoring:** per-code caps and rebalanced weights (scoring-v3) ([a613467](https://github.com/getplumber/plumber/commit/a613467444fe5f68228fdfcd8cb4cc263c1b6b7e))

## [0.2.21](https://github.com/getplumber/plumber/compare/v0.2.20...v0.2.21) (2026-04-28)


### ✨ Features

* **controls:** Change severities ([c213692](https://github.com/getplumber/plumber/commit/c21369274c39deec3b8d9e501261fc6703aa9033))

## [0.2.20](https://github.com/getplumber/plumber/compare/v0.2.19...v0.2.20) (2026-04-28)


### ✨ Features

* **controls:** ALlow issues 102 and 103 to trigger at the same time ([fdd4616](https://github.com/getplumber/plumber/commit/fdd461672f64e563281dd74e26879517ba002a84))

## [0.2.19](https://github.com/getplumber/plumber/compare/v0.2.18...v0.2.19) (2026-04-24)

## [0.2.18](https://github.com/getplumber/plumber/compare/v0.2.17...v0.2.18) (2026-04-24)

## [0.2.17](https://github.com/getplumber/plumber/compare/v0.2.16...v0.2.17) (2026-04-24)

## [0.2.16](https://github.com/getplumber/plumber/compare/v0.2.15...v0.2.16) (2026-04-24)

## [0.2.15](https://github.com/getplumber/plumber/compare/v0.2.14...v0.2.15) (2026-04-24)

## [0.2.14](https://github.com/getplumber/plumber/compare/v0.2.13...v0.2.14) (2026-04-24)

## [0.2.13](https://github.com/getplumber/plumber/compare/v0.2.12...v0.2.13) (2026-04-24)

## [0.2.12](https://github.com/getplumber/plumber/compare/v0.2.11...v0.2.12) (2026-04-24)

## [0.2.11](https://github.com/getplumber/plumber/compare/v0.2.10...v0.2.11) (2026-04-24)


### 🐛 Bug Fixes

* **conf:** Trust sha pinned versions of plumber ([090f8c7](https://github.com/getplumber/plumber/commit/090f8c71c7266b91534cca79db1eb50747bb6133))

## [0.2.10](https://github.com/getplumber/plumber/compare/v0.2.9...v0.2.10) (2026-04-24)

## [0.2.9](https://github.com/getplumber/plumber/compare/v0.2.8...v0.2.9) (2026-04-23)


### ✨ Features

* **scoring:** Change issues severities and dampen score loss ([8af879a](https://github.com/getplumber/plumber/commit/8af879a71ca3c68e248d76df67bd6c7266d69b75))

## [0.2.8](https://github.com/getplumber/plumber/compare/v0.2.7...v0.2.8) (2026-04-22)


### 🐛 Bug Fixes

* **gitlab:** handle scalar include in GitlabCIConf unmarshalling ([a5888cf](https://github.com/getplumber/plumber/commit/a5888cf1b39c5280c1b04fcc311fda26b917b1b7))
* **tests:** Add more exhaustive tests for unmarshaling error on inclusion ([a3c0bf1](https://github.com/getplumber/plumber/commit/a3c0bf1ff2e47bd7dffabf37aae7e21dd90775b9))

## [0.2.7](https://github.com/getplumber/plumber/compare/v0.2.6...v0.2.7) (2026-04-21)


### 🐛 Bug Fixes

* **mr:** Mr badge must take to doc ([f99986b](https://github.com/getplumber/plumber/commit/f99986b910cc433b52372b91204914b7c37e9ce5))

## [0.2.6](https://github.com/getplumber/plumber/compare/v0.2.5...v0.2.6) (2026-04-21)


### ✨ Features

* **cli:** Bump versions ([4e37488](https://github.com/getplumber/plumber/commit/4e37488ea17f7ee78fcb5abbdce455bf9f190756))

## [0.2.5](https://github.com/getplumber/plumber/compare/v0.2.4...v0.2.5) (2026-04-20)


### ✨ Features

* **scoring:** Update scoring badge url to point to our doc and update scoring doc to including letter descriptions ([58bad14](https://github.com/getplumber/plumber/commit/58bad14d7e655124eb510f3c96493ce2e551475a))

## [0.2.4](https://github.com/getplumber/plumber/compare/v0.2.3...v0.2.4) (2026-04-20)


### ✨ Features

* **release:** Update release to use app + update default trustedUrls ([00f97a2](https://github.com/getplumber/plumber/commit/00f97a2dc1147a3a96da3d6ef0b8c5bf5b25df24))


### 🐛 Bug Fixes

* **ci:** Replace with app id ([5f880b9](https://github.com/getplumber/plumber/commit/5f880b943711e0aadfa40a0a6253e224c3f63271))

## [0.2.3](https://github.com/getplumber/plumber/compare/v0.2.2...v0.2.3) (2026-04-20)

## [0.1.84](https://github.com/getplumber/plumber/compare/v0.1.83...v0.1.84) (2026-04-17)


### ✨ Features

* **score:** Set scoring go v1 and update some severities ([6402fd9](https://github.com/getplumber/plumber/commit/6402fd9002a8c5ed1f1bdeae8eb2b00091e4b1d1))

## [0.1.83](https://github.com/getplumber/plumber/compare/v0.1.82...v0.1.83) (2026-04-17)


### ✨ Features

* **artifact:** new scoring concept: ([ab7d4b6](https://github.com/getplumber/plumber/commit/ab7d4b6b4f262ed50a7d8af3c3907e1387c2eae4))

## [0.1.82](https://github.com/getplumber/plumber/compare/v0.1.81...v0.1.82) (2026-04-13)


### ✨ Features

* **cmd:** Add explain command that explains briefly issues ([88f2b91](https://github.com/getplumber/plumber/commit/88f2b917c5a25c29a9a33f1f9478f83826019cd4))


### 🐛 Bug Fixes

* **ci:** Update alpine image to 3.22 and only fail CI when issues have known fixes - no point otherwise ([f5b9edc](https://github.com/getplumber/plumber/commit/f5b9edcf46169d060db0e8da03ad89fea6a48db2))
* **go:** Update to go 1.26 ([3960953](https://github.com/getplumber/plumber/commit/39609530367dbad02692779d4442f180cb6e707c))

## [0.1.81](https://github.com/getplumber/plumber/compare/v0.1.80...v0.1.81) (2026-04-03)

## [0.1.80](https://github.com/getplumber/plumber/compare/v0.1.79...v0.1.80) (2026-04-03)

## [0.1.79](https://github.com/getplumber/plumber/compare/v0.1.78...v0.1.79) (2026-04-03)

## [0.1.78](https://github.com/getplumber/plumber/compare/v0.1.77...v0.1.78) (2026-04-03)

## [0.1.77](https://github.com/getplumber/plumber/compare/v0.1.76...v0.1.77) (2026-04-02)


### ✨ Features

* **control:** Add control to detect basic DinD and unsecure DinD ([6a03424](https://github.com/getplumber/plumber/commit/6a034247c60348572dc4a039101ae14b6b49ab82))

## [0.1.76](https://github.com/getplumber/plumber/compare/v0.1.75...v0.1.76) (2026-03-31)


### ✨ Features

* **control:** Add control to detect overriden variables pipelineMustNotOverrideJobVariables ([bd095da](https://github.com/getplumber/plumber/commit/bd095daaaee9294fb92f1afa4a76c47e9d24fab6))

## [0.1.75](https://github.com/getplumber/plumber/compare/v0.1.74...v0.1.75) (2026-03-27)

## [0.2.0](https://github.com/getplumber/plumber/compare/v0.1.74...v0.2.0) (2026-03-27)

## [0.2.0](https://github.com/getplumber/plumber/compare/v0.1.74...v0.2.0) (2026-03-27)

## [0.2.0](https://github.com/getplumber/plumber/compare/v0.1.74...v0.2.0) (2026-03-27)

## [0.2.0](https://github.com/getplumber/plumber/compare/v0.1.74...v0.2.0) (2026-03-27)

## [0.1.74](https://github.com/getplumber/plumber/compare/v0.1.73...v0.1.74) (2026-03-27)


### ✨ Features

* **cmd:** Add new flag --ci-config-path to allow overriding .gitlab-ci.yml ([150e230](https://github.com/getplumber/plumber/commit/150e2308f39cab64b54e4dba49b24770053ab4a3))

## [0.1.73](https://github.com/getplumber/plumber/compare/v0.1.72...v0.1.73) (2026-03-23)


### 🐛 Bug Fixes

* **ci:** Enable attestation arrival in artifacts ([8de06af](https://github.com/getplumber/plumber/commit/8de06affa41da3f5b7ced83a192d3bbdbc42d056))

## [0.1.72](https://github.com/getplumber/plumber/compare/v0.1.71...v0.1.72) (2026-03-20)


### 🐛 Bug Fixes

* **pipeline:** Attach attestation to container ([e465aa2](https://github.com/getplumber/plumber/commit/e465aa2de339352e53dd933607dfa7f5f8e00102))

## [0.1.71](https://github.com/getplumber/plumber/compare/v0.1.70...v0.1.71) (2026-03-20)


### 🐛 Bug Fixes

* **readme:** Bump to 0.1.71 ([ae64855](https://github.com/getplumber/plumber/commit/ae64855db19dce1396186357b41f2d067776f42f))

## [0.1.70](https://github.com/getplumber/plumber/compare/v0.1.69...v0.1.70) (2026-03-20)

## [0.1.69](https://github.com/getplumber/plumber/compare/v0.1.68...v0.1.69) (2026-03-18)


### ✨ Features

* **control:** Add control to check unverified inline script exceution ([cbb416b](https://github.com/getplumber/plumber/commit/cbb416b0c4984be268fd1c8accde589af925578f))

## [0.1.68](https://github.com/getplumber/plumber/compare/v0.1.67...v0.1.68) (2026-03-17)


### 🐛 Bug Fixes

* **issues:** Update issues link ([bc42f2f](https://github.com/getplumber/plumber/commit/bc42f2fdd8c0b74e210d254423e57951327aa48a))

## [0.1.67](https://github.com/getplumber/plumber/compare/v0.1.66...v0.1.67) (2026-03-16)


### ✨ Features

* add structured error codes (PLB-XXXX) with documentation links ([692f9d4](https://github.com/getplumber/plumber/commit/692f9d429d779eaa3df27f743314c7b7e247533f)), closes [#92](https://github.com/getplumber/plumber/issues/92)


### 🐛 Bug Fixes

* **issues:** Update issues urls and prefix ([7ced522](https://github.com/getplumber/plumber/commit/7ced52221ba9b7c5be9670ad386d56fc409e099f))

## [0.1.66](https://github.com/getplumber/plumber/compare/v0.1.65...v0.1.66) (2026-03-13)


### 🐛 Bug Fixes

* **analysis:** Fix output that --failing-warnings exits with code 2 ([2a23489](https://github.com/getplumber/plumber/commit/2a2348924758460d6a7c45f02afc83da27fbe27a))

## [0.1.65](https://github.com/getplumber/plumber/compare/v0.1.64...v0.1.65) (2026-03-13)


### ✨ Features

* **cmd:** differentiate exit codes for compliance vs runtime errors (closes [#61](https://github.com/getplumber/plumber/issues/61)) ([b07f2f8](https://github.com/getplumber/plumber/commit/b07f2f8d58e40e4dabdc1dd48beec0019854c2c7))

## [0.1.64](https://github.com/getplumber/plumber/compare/v0.1.63...v0.1.64) (2026-03-13)


### ✨ Features

* **controls:** Add securityJobsMustNotBeWeakened control: ([6dbad42](https://github.com/getplumber/plumber/commit/6dbad42f3ebf4fa49895bb07840a976ced4f4dc3))


### 🐛 Bug Fixes

* **dockerfile:** Update builder image to remove vulns ([7d620c9](https://github.com/getplumber/plumber/commit/7d620c9c04a63310dadc1d55f179b4b035dc5428))

## [0.1.63](https://github.com/getplumber/plumber/compare/v0.1.62...v0.1.63) (2026-03-11)

## [0.1.62](https://github.com/getplumber/plumber/compare/v0.1.61...v0.1.62) (2026-03-11)

## [0.1.61](https://github.com/getplumber/plumber/compare/v0.1.60...v0.1.61) (2026-03-10)


### ✨ Features

* **conf:** Add conf diff ([d48e5e1](https://github.com/getplumber/plumber/commit/d48e5e118d4a57fbd3ed260158a68c0f82bb1e17)), closes [#62](https://github.com/getplumber/plumber/issues/62)


### 🐛 Bug Fixes

* **control:** Add doc and fix edge cases: ([13359f7](https://github.com/getplumber/plumber/commit/13359f7f57c2964e3b3a73ca9243863f83de79a0))

## [0.1.60](https://github.com/getplumber/plumber/compare/v0.1.59...v0.1.60) (2026-03-06)

## [0.1.59](https://github.com/getplumber/plumber/compare/v0.1.58...v0.1.59) (2026-03-06)


### ✨ Features

* **ci:** Add openssf best practices ([c99cc15](https://github.com/getplumber/plumber/commit/c99cc1514ae1fa05e8ea2f5501210a798bba3434))

## [0.1.58](https://github.com/getplumber/plumber/compare/v0.1.57...v0.1.58) (2026-03-06)


### ✨ Features

* **ci:** Add go vuln checks and ask dependabot to update go deps ([3e588c7](https://github.com/getplumber/plumber/commit/3e588c78004fbe63ee6a4f086a2f0112ddaa6f3f))

## [0.1.57](https://github.com/getplumber/plumber/compare/v0.1.56...v0.1.57) (2026-03-05)


### 🐛 Bug Fixes

* **ci:** Improve scorecard score: ([c784ba6](https://github.com/getplumber/plumber/commit/c784ba63af49208639b4ba9678c447ba88ee92d5))
* **ci:** Pin builder image ([d8b88f9](https://github.com/getplumber/plumber/commit/d8b88f9322f7d16d8d1218fa290c1a329d715955))

## [0.1.56](https://github.com/getplumber/plumber/compare/v0.1.55...v0.1.56) (2026-03-05)


### 🐛 Bug Fixes

* **ci:** Ensure slsa3 attestation is uploaded ([29a33c0](https://github.com/getplumber/plumber/commit/29a33c0c2a8a91e03f96a74d23e4738a228dafae))

## [0.1.55](https://github.com/getplumber/plumber/compare/v0.1.54...v0.1.55) (2026-03-05)


### 🐛 Bug Fixes

* **ci:** Bump semantic release and upload artifact versions ([26d81f9](https://github.com/getplumber/plumber/commit/26d81f9d1e2aa1bc061f3da22b4b428c789c358d))

## [0.1.54](https://github.com/getplumber/plumber/compare/v0.1.53...v0.1.54) (2026-03-05)


### 🐛 Bug Fixes

* **ci:** Allow slsa3 stage to write ([fea8113](https://github.com/getplumber/plumber/commit/fea8113e6bac78eae5226d533bd4877601f00f72))
* **ci:** Make salsa upload artifacts before release ([bff7fcb](https://github.com/getplumber/plumber/commit/bff7fcbb8fe1a93d8dcbbe877b6eccc83fcf0792))

## [0.1.53](https://github.com/getplumber/plumber/compare/v0.1.52...v0.1.53) (2026-03-05)


### ✨ Features

* **ci:** add SLSA 3 provenance, OpenSSF Scorecard, and security hardening ([5dad4a3](https://github.com/getplumber/plumber/commit/5dad4a38550416da5bc2f8d59ac9373e9eb00423))


### 🐛 Bug Fixes

* **ci:** Update versions and creds handling: ([cb3477a](https://github.com/getplumber/plumber/commit/cb3477aba3d2a46f1ce70b7b57bfc43abba9b5bc))

## [0.1.52](https://github.com/getplumber/plumber/compare/v0.1.51...v0.1.52) (2026-03-04)


### ✨ Features

* **controls:** Add unsafe variable expansion control for user-filled predefined variables ([0f7ec72](https://github.com/getplumber/plumber/commit/0f7ec723ff0b03ffb1c345fa393eaa8f9e022dd7))

## [0.1.51](https://github.com/getplumber/plumber/compare/v0.1.50...v0.1.51) (2026-03-03)


### ✨ Features

* **controls:** Add debug trace detection control ([5e08b97](https://github.com/getplumber/plumber/commit/5e08b974d17ee2468768f6b8a2917b09eddfe0ff)), closes [#86](https://github.com/getplumber/plumber/issues/86)


### 🐛 Bug Fixes

* **rebase:** Rebase on main and add spinner ([20e8c63](https://github.com/getplumber/plumber/commit/20e8c63c5334875e467244fb55bcb059e978c3b8))

## [0.1.50](https://github.com/getplumber/plumber/compare/v0.1.49...v0.1.50) (2026-03-03)


### ✨ Features

* **cmd:** Add progress spinner during analysis ([80b1bad](https://github.com/getplumber/plumber/commit/80b1bad2a9b556d0e8414e2c90b4199cda5b26c4)), closes [#64](https://github.com/getplumber/plumber/issues/64)

## [0.1.49](https://github.com/getplumber/plumber/compare/v0.1.48...v0.1.49) (2026-03-03)


### ✨ Features

* **ci:** Replace trivvy with grype ([984286f](https://github.com/getplumber/plumber/commit/984286f2ca871792b8a12e34bea7a647cb72450f))

## [0.1.48](https://github.com/getplumber/plumber/compare/v0.1.47...v0.1.48) (2026-03-03)


### ✨ Features

* **ci:** Add dependabot ([3480a77](https://github.com/getplumber/plumber/commit/3480a777b3ef3bcf1dd72269da67aad28c3fcf0b))
* **ci:** Start adding test, lint, scan and pin versions by digest ([ec77e70](https://github.com/getplumber/plumber/commit/ec77e709864ddf621ca5337de3345c5c18627466))


### 🐛 Bug Fixes

* **ci:** Fix CI lint issues ([5288379](https://github.com/getplumber/plumber/commit/528837904a46b7b6334bbfe5f767d200faebdc81))

## [0.1.47](https://github.com/getplumber/plumber/compare/v0.1.46...v0.1.47) (2026-02-25)


### ✨ Features

* **controls:** Add overridden component and templates issue & integration into pbom and cyclonedex ([e970c27](https://github.com/getplumber/plumber/commit/e970c27697c29873057a5f6b6109715ba47d3896))

## [0.1.46](https://github.com/getplumber/plumber/compare/v0.1.45...v0.1.46) (2026-02-25)


### ✨ Features

* **cmd:** Add --fail-warnings on the analyze and config validate commands ([fbc5839](https://github.com/getplumber/plumber/commit/fbc58391ebc1e51d412588ed5748587a6e125227))
* **cmd:** validating config file before analysis ([a1dc4bd](https://github.com/getplumber/plumber/commit/a1dc4bd7c14d4fe230f770849c0b12683fba8323))


### ♻️ Refactoring

* **cmd:** extract config validation logic ([db02f52](https://github.com/getplumber/plumber/commit/db02f524a28a83645631a0c7325bea161f1d86db))

## [0.1.45](https://github.com/getplumber/plumber/compare/v0.1.44...v0.1.45) (2026-02-25)


### ✨ Features

* **cmd:** notify user when a newer version of plumber is available ([deca33f](https://github.com/getplumber/plumber/commit/deca33f74d9c2f1c2468d8ce98a5693df1fa9d9c)), closes [#39](https://github.com/getplumber/plumber/issues/39)
* **version:** async update check with opt-out ([a1ef745](https://github.com/getplumber/plumber/commit/a1ef74553e85c2341e803ea4ec683f6f0c4d6e31))


### 🐛 Bug Fixes

* **release:** Persist creds throughout release cycle ([4483cf0](https://github.com/getplumber/plumber/commit/4483cf0fc8704f0763f95ee8bfc28462be66e157))

## [0.1.45](https://github.com/getplumber/plumber/compare/v0.1.44...v0.1.45) (2026-02-25)


### ✨ Features

* **cmd:** notify user when a newer version of plumber is available ([deca33f](https://github.com/getplumber/plumber/commit/deca33f74d9c2f1c2468d8ce98a5693df1fa9d9c)), closes [#39](https://github.com/getplumber/plumber/issues/39)
* **version:** async update check with opt-out ([a1ef745](https://github.com/getplumber/plumber/commit/a1ef74553e85c2341e803ea4ec683f6f0c4d6e31))

## [0.1.44](https://github.com/getplumber/plumber/compare/v0.1.43...v0.1.44) (2026-02-19)


### ✨ Features

* **analyze:** add --controls and --skip-controls control filtering ([9a9aca0](https://github.com/getplumber/plumber/commit/9a9aca0a50e63eb27a7f7c8f5470ae6922ff425c))


### 🐛 Bug Fixes

* **controls:** Fix bug in controls parsing and swap around some functions and files ([cdf0507](https://github.com/getplumber/plumber/commit/cdf050792ce83b674ce80429f63767d81c90f321))

## [0.1.43](https://github.com/getplumber/plumber/compare/v0.1.42...v0.1.43) (2026-02-18)


### ✨ Features

* **config:** Add ValidateKnownKeys to warn on unknown config keys ([4c33ca3](https://github.com/getplumber/plumber/commit/4c33ca3c980cc57419b7b457bfae09c7543ba8d3)), closes [#58](https://github.com/getplumber/plumber/issues/58) [#58](https://github.com/getplumber/plumber/issues/58)


### 🐛 Bug Fixes

* **config:** Fix compilation issues + make validation recursive to test subkeys ([405abe4](https://github.com/getplumber/plumber/commit/405abe4dc7f78f2bee3e72b7e94f7f9a7568c4d7))

## [0.1.42](https://github.com/getplumber/plumber/compare/v0.1.41...v0.1.42) (2026-02-17)


### ✨ Features

* **analysis:** Add --mr-comment to create mr comments during analysis. Add --badge to create/update Plumber compliance badge when running on default remote branch ([4cba483](https://github.com/getplumber/plumber/commit/4cba4839ce3512ef2da7ff5b9512dca701d2a7f7))

## [0.1.41](https://github.com/getplumber/plumber/compare/v0.1.40...v0.1.41) (2026-02-12)


### ✨ Features

* **local:** Enable lint, validation and analysis of local .gitlab-ci.yml as well as local reoslution of include: local types. ([5a2a3aa](https://github.com/getplumber/plumber/commit/5a2a3aa3b67c8489289bf98f47f9494f386f6458))

## [0.1.40](https://github.com/getplumber/plumber/compare/v0.1.39...v0.1.40) (2026-02-12)


### ✨ Features

* **UX:** Integrate the control pinned by digest inside the immutable one ([87bd450](https://github.com/getplumber/plumber/commit/87bd45074c7d0710f67dfe23e486421eda1baf39))

## [0.1.39](https://github.com/getplumber/plumber/compare/v0.1.38...v0.1.39) (2026-02-12)


### ✨ Features

* **UX:** If a control is misisng from .plumber.yaml simply skip it instead of returning an error ([3eec388](https://github.com/getplumber/plumber/commit/3eec388d75d0e28792c580dc95c79f89663af5e3))

## [0.1.38](https://github.com/getplumber/plumber/compare/v0.1.37...v0.1.38) (2026-02-12)


### ✨ Features

* **controls:** add image digest pinning control ([ea538a9](https://github.com/getplumber/plumber/commit/ea538a954def56d4695b0d766f3bb1aff8ee7bbd))


### 🐛 Bug Fixes

* **control:** Disable sha pin by default and update readme ([1d24837](https://github.com/getplumber/plumber/commit/1d2483747880d2f6f53b87b64064975bffb313e1))

## [0.1.37](https://github.com/getplumber/plumber/compare/v0.1.36...v0.1.37) (2026-02-11)


### ✨ Features

* **artifact:** Add new concept: Pipeline Bill Of Materials (PBOM) and add cyclonedx output format support ([7097605](https://github.com/getplumber/plumber/commit/7097605f85123ea7599e67d7b22e34bfa13e726b))

## [0.1.36](https://github.com/getplumber/plumber/compare/v0.1.35...v0.1.36) (2026-02-11)


### ✨ Features

* **conf:** Add reference to examples in test file for required includes ([a8ec829](https://github.com/getplumber/plumber/commit/a8ec82961ab5152a3b6a1bff938afbc63978b7e6))

## [0.1.35](https://github.com/getplumber/plumber/compare/v0.1.34...v0.1.35) (2026-02-11)


### 🐛 Bug Fixes

* **detection:** support SSH URL and Git protocol formats in remote auto-detection ([8e162aa](https://github.com/getplumber/plumber/commit/8e162aaf7a9f21cedd183edf2a3aa00c6dc91b5d)), closes [#36](https://github.com/getplumber/plumber/issues/36)

## [0.1.34](https://github.com/getplumber/plumber/compare/v0.1.33...v0.1.34) (2026-02-10)


### ✨ Features

* **control:** Support Natural Language in pipeline inclusion for templates and components ([59c4edd](https://github.com/getplumber/plumber/commit/59c4edddb2750296d06d282e7c5efd272e3aa81d))

## [0.1.33](https://github.com/getplumber/plumber/compare/v0.1.32...v0.1.33) (2026-02-10)


### 🐛 Bug Fixes

* **branch:** use correct SHA for ciConfig query when --branch is specified ([1729084](https://github.com/getplumber/plumber/commit/1729084509de141d282e3a3d49c62fe7864e385e))

## [0.1.32](https://github.com/getplumber/plumber/compare/v0.1.31...v0.1.32) (2026-02-04)


### ✨ Features

* **control:** Make component collecetion compatible with gitlab built-in components ([532f071](https://github.com/getplumber/plumber/commit/532f071544c58f8c3af1cbf4771b43a1e296a799))

## [0.1.31](https://github.com/getplumber/plumber/compare/v0.1.30...v0.1.31) (2026-02-04)


### ✨ Features

* **control:** Add 3 new controls ([591a850](https://github.com/getplumber/plumber/commit/591a8509f47c1cc21eb3bf71ad185163368ba033))

## [0.1.30](https://github.com/getplumber/plumber/compare/v0.1.29...v0.1.30) (2026-02-03)


### ✨ Features

* **analysis:** Allow auto-detection for gitlab url and project during analysis + update banner ([e7a20e6](https://github.com/getplumber/plumber/commit/e7a20e6e2b49bdf7cc7805effebc765e73930b2d))

## [0.1.29](https://github.com/getplumber/plumber/compare/v0.1.28...v0.1.29) (2026-02-03)


### ✨ Features

* **conf:** Add conf view and move generate under conf ([8e549e9](https://github.com/getplumber/plumber/commit/8e549e97ab462dbf46d7f5d25dea8fd77989c796))

## [0.1.28](https://github.com/getplumber/plumber/compare/v0.1.27...v0.1.28) (2026-02-02)


### ✨ Features

* **update:** Empty commit ([b7bd04f](https://github.com/getplumber/plumber/commit/b7bd04fa8ab8430c15afd625ea27ce3ae2030e8e))

## [0.1.27](https://github.com/getplumber/plumber/compare/v0.1.26...v0.1.27) (2026-01-30)


### ✨ Features

* **ci:** Run on ubuntu 24.04 instead of latest ([b5473d2](https://github.com/getplumber/plumber/commit/b5473d2d527dc6672f332670d729f2eb4701944f))

## [0.1.26](https://github.com/getplumber/plumber/compare/v0.1.25...v0.1.26) (2026-01-30)


### ✨ Features

* **brew:** Test release 0.1.26 ([1848d52](https://github.com/getplumber/plumber/commit/1848d5248fd9c38cc54d8da11b24ef9694afb48d))

## [0.1.25](https://github.com/getplumber/plumber/compare/v0.1.24...v0.1.25) (2026-01-30)


### 🐛 Bug Fixes

* **brew:** Typo in release ([6c80575](https://github.com/getplumber/plumber/commit/6c80575c26f7294e8fa3a1553d10aa3f88864adb))
* **brew:** Typo in release ([4d7b905](https://github.com/getplumber/plumber/commit/4d7b905d84e47f25cda4c7b770b0f8660f453f7e))

## [0.1.24](https://github.com/getplumber/plumber/compare/v0.1.23...v0.1.24) (2026-01-30)


### ✨ Features

* **brew:** Enable automatic updating of brew tap formula repo upon new release ([ead9860](https://github.com/getplumber/plumber/commit/ead98601a2e355403975b087a5f0da1b3653fb76))

## [0.1.23](https://github.com/getplumber/plumber/compare/v0.1.22...v0.1.23) (2026-01-30)


### ✨ Features

* **conf:** Correct dockerfile and release file ([34263ec](https://github.com/getplumber/plumber/commit/34263ec71a90183a65e9b1511e90f34ce6d2e1a2))

## [0.1.22](https://github.com/getplumber/plumber/compare/v0.1.21...v0.1.22) (2026-01-30)


### ✨ Features

* **conf:** Allow conf generation with command ([7390e76](https://github.com/getplumber/plumber/commit/7390e763055c23a44506ba43db2331fb09a0b0e7))

## [0.1.21](https://github.com/getplumber/plumber/compare/v0.1.20...v0.1.21) (2026-01-29)


### ✨ Features

* **analyze:** Make conf and threshold optional ([bf6a4df](https://github.com/getplumber/plumber/commit/bf6a4dfc3c306d0bb9bd3cd8e7e6a20bcaf9522a))

## [0.1.20](https://github.com/getplumber/plumber/compare/v0.1.19...v0.1.20) (2026-01-28)


### ✨ Features

* **license:** Update license in readme to MPL-2.0 ([4cbab86](https://github.com/getplumber/plumber/commit/4cbab86370f2ee3c5d010d5888e17e1d6fa9d445))

## [0.1.19](https://github.com/getplumber/plumber/compare/v0.1.18...v0.1.19) (2026-01-23)


### 🐛 Bug Fixes

* **bug:** Cleanup some dead code ([fa7e1ae](https://github.com/getplumber/plumber/commit/fa7e1ae3f445ed2047c5ab4ef0a4a66f0bc8ad93))

## [0.1.18](https://github.com/getplumber/plumber/compare/v0.1.17...v0.1.18) (2026-01-23)


### ✨ Features

* **conf:** Introduce priority and automatic detection of conf files ([91ef31b](https://github.com/getplumber/plumber/commit/91ef31b3a43b1fa150a8fba1c2c880a2220b80ef))

## [0.1.17](https://github.com/getplumber/plumber/compare/v0.1.16...v0.1.17) (2026-01-23)


### ✨ Features

* **analysis:** Revert CI_JOB_TOKEN ([6c12fb5](https://github.com/getplumber/plumber/commit/6c12fb59ad73147ca96c3e58ce570eab751706eb))

## [0.1.16](https://github.com/getplumber/plumber/compare/v0.1.15...v0.1.16) (2026-01-23)


### 🐛 Bug Fixes

* **analysis:** If no controls ran (e.g., data collection failed), compliance is 0% - we can't verify anything ([7ec0e72](https://github.com/getplumber/plumber/commit/7ec0e72ca459539c4a8e4d4fdbc04faf01ddfae8))

## [0.1.15](https://github.com/getplumber/plumber/compare/v0.1.14...v0.1.15) (2026-01-23)


### ✨ Features

* **component:** Allow verbosity in component ([b59015a](https://github.com/getplumber/plumber/commit/b59015a9bd64213ca0b3cf21ea02b16e833eee13))

## [0.1.14](https://github.com/getplumber/plumber/compare/v0.1.13...v0.1.14) (2026-01-23)


### ✨ Features

* **controls:** Rename control outputs and config to make them more human-readable & Start using CI_JOB_TOKEN if in the CI ([6669707](https://github.com/getplumber/plumber/commit/66697073a13a337230f88a5ba1213def645f474d))

## [0.1.13](https://github.com/getplumber/plumber/compare/v0.1.12...v0.1.13) (2026-01-22)


### ✨ Features

* **log:** Improve logging experience ([426bcf8](https://github.com/getplumber/plumber/commit/426bcf817bc62c382b5487443832b49372cbe890))

## [0.1.12](https://github.com/getplumber/plumber/compare/v0.1.11...v0.1.12) (2026-01-22)


### ✨ Features

* **UX:** Define default output file, add output json example ([3dbfa1c](https://github.com/getplumber/plumber/commit/3dbfa1c9172b561e35ce52d834e794bc2fb08091))

## [0.1.11](https://github.com/getplumber/plumber/compare/v0.1.10...v0.1.11) (2026-01-22)


### ✨ Features

* **naming:** Rename components to plumber, no need for the analyze suffix ([53a0816](https://github.com/getplumber/plumber/commit/53a08165e7d879099606505c98cce7abc45715eb))

## [0.1.10](https://github.com/getplumber/plumber/compare/v0.1.9...v0.1.10) (2026-01-22)


### ✨ Features

* **output:** Improve readability of printed results ([97d708f](https://github.com/getplumber/plumber/commit/97d708f75d5b76fba6bb3724543837eb371f5c04))

## [0.1.9](https://github.com/getplumber/plumber/compare/v0.1.8...v0.1.9) (2026-01-21)


### 🐛 Bug Fixes

* **build:** Move release creation to after asset upload ([bc96e39](https://github.com/getplumber/plumber/commit/bc96e39f0a4fc56185b62199a1f0da8e6a503367))

## [0.1.8](https://github.com/getplumber/plumber/compare/v0.1.7...v0.1.8) (2026-01-21)


### ✨ Features

* **build:** Add platforms binary releases ([01d9bfa](https://github.com/getplumber/plumber/commit/01d9bfa79b80cf9d2c7ea6d1984e2acc7a4db9bb))

## [0.1.7](https://github.com/getplumber/plumber/compare/v0.1.6...v0.1.7) (2026-01-19)


### 🐛 Bug Fixes

* **analysis:** Fix bug where analyzed branch was being mistaken for branches to protect ([afdd5f8](https://github.com/getplumber/plumber/commit/afdd5f8424a3a05120e50feb3dd99909bd5dba6a))

## [0.1.6](https://github.com/getplumber/plumber/compare/v0.1.5...v0.1.6) (2026-01-19)


### 🐛 Bug Fixes

* **comment:** Add timeout comment to client ([15df3f0](https://github.com/getplumber/plumber/commit/15df3f002dea5c9ba5a6a95b9943eafa1dc0230d))

## [0.1.5](https://github.com/getplumber/plumber/compare/v0.1.4...v0.1.5) (2026-01-19)


### 🐛 Bug Fixes

* **component:** Add full docker path to plumber as trusted ([d7732c8](https://github.com/getplumber/plumber/commit/d7732c8d1fefd7f12730e60e963a703d2a120a64))

## [0.1.4](https://github.com/getplumber/plumber/compare/v0.1.3...v0.1.4) (2026-01-19)


### 🐛 Bug Fixes

* **doc:** Add plumber to trusted images ([2a80e1a](https://github.com/getplumber/plumber/commit/2a80e1a831d42b31d75a5af5407a2a2e7582473a))

## [0.1.3](https://github.com/getplumber/plumber/compare/v0.1.2...v0.1.3) (2026-01-19)


### 🐛 Bug Fixes

* **variables:** Fix self referential variable ([d5aa9a9](https://github.com/getplumber/plumber/commit/d5aa9a93891b61c7a70a63f533d676084820a03a))

## [0.1.2](https://github.com/getplumber/plumber/compare/v0.1.1...v0.1.2) (2026-01-19)


### ✨ Features

* **build:** Move to alpine to make command customizable in CI ([763bcf3](https://github.com/getplumber/plumber/commit/763bcf3eadd21fdf53503033b00ced44b1a6b862))
* **release:** Downgrade feat to patch ([eb30e81](https://github.com/getplumber/plumber/commit/eb30e8183466068954edbd4e700986e02bfd72af))

## [0.2.0](https://github.com/getplumber/plumber/compare/v0.1.1...v0.2.0) (2026-01-19)


### ✨ Features

* **build:** Move to alpine to make command customizable in CI ([763bcf3](https://github.com/getplumber/plumber/commit/763bcf3eadd21fdf53503033b00ced44b1a6b862))

## [0.1.1](https://github.com/getplumber/plumber/compare/v0.1.0...v0.1.1) (2026-01-19)


### 🐛 Bug Fixes

* **release:** empty commit to trigger release and push ([e8bd954](https://github.com/getplumber/plumber/commit/e8bd954354e6c11ceef9fc53c89d634196a0e7af))

## [0.0.1](https://github.com/getplumber/plumber/compare/v0.0.0...v0.0.1) (2026-01-19)


### 🐛 Bug Fixes

* **license:** Update to use Elv2 license ([01656d0](https://github.com/getplumber/plumber/commit/01656d0664524323264bd5cbd7d1cb3419e1f7ce))
* **naming:** Fix further naming convention with plumber ([3389f25](https://github.com/getplumber/plumber/commit/3389f2581be70a079990490e0880b3f15160c972))
* **naming:** Rename to plumber and disable majors ([f442113](https://github.com/getplumber/plumber/commit/f442113514cebd654431a80e2d30b2ea1289dbfa))
