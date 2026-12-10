## [0.4.0](https://github.com/krypsis-io/wick/compare/v0.3.1...v0.4.0) (2026-10-17)

### Features

* close secret detection gaps and mask --report values ([#39](https://github.com/krypsis-io/wick/issues/39)) ([19818de](https://github.com/krypsis-io/wick/commit/19818dede49dc7586cb1be9c43307cc3a1c85f53))

## [0.6.0](https://github.com/krypsis-io/wick/compare/v0.5.1...v0.6.0) (2026-12-10)


### Features

* add a Claude Code hook that redacts Bash and MCP tool output ([#95](https://github.com/krypsis-io/wick/issues/95)) ([3430338](https://github.com/krypsis-io/wick/commit/3430338abab948b72ecf3a4f6893ebd8010d460f))
* add a proxy mode to the config loader ([#72](https://github.com/krypsis-io/wick/issues/72)) ([8ead42b](https://github.com/krypsis-io/wick/commit/8ead42b5f89fdd24165f1e46252b0e3da94f2c8c))
* add agent proxy log stream redaction ([#82](https://github.com/krypsis-io/wick/issues/82)) ([1c54e97](https://github.com/krypsis-io/wick/commit/1c54e9774da43a2fb9b5b08a4adc148519db9f65))
* add the agent proxy core ([#80](https://github.com/krypsis-io/wick/issues/80)) ([ab54302](https://github.com/krypsis-io/wick/commit/ab5430273b0fea0f310c57bd94327f66147ea87e))
* add the agent proxy read-only policy ([#83](https://github.com/krypsis-io/wick/issues/83)) ([bfe4cb7](https://github.com/krypsis-io/wick/commit/bfe4cb7f74e192c98e2f580f79e8fcc05e61f3e4))
* add the agent proxy response pipeline ([#84](https://github.com/krypsis-io/wick/issues/84)) ([8367832](https://github.com/krypsis-io/wick/commit/836783229a843ca381bdb5166ef7e7ceefe93911))
* add the wick run and wick proxy commands ([#88](https://github.com/krypsis-io/wick/issues/88)) ([63dab1d](https://github.com/krypsis-io/wick/commit/63dab1d6b7d407515eea2aa14d9754698cd5473a))
* add tokenize support to the agent proxy ([#87](https://github.com/krypsis-io/wick/issues/87)) ([d397aeb](https://github.com/krypsis-io/wick/commit/d397aebdd3e158792e4d039494ebe5a13f18ceb4))
* package wick as a kubectl plugin ([#90](https://github.com/krypsis-io/wick/issues/90)) ([31934b9](https://github.com/krypsis-io/wick/commit/31934b9683bba45ad21911936670f2a9a6a24e01))


### Bug Fixes

* close redaction gaps in cookie parsing and header and generic-key rules ([#99](https://github.com/krypsis-io/wick/issues/99)) ([a6fb25b](https://github.com/krypsis-io/wick/commit/a6fb25bb90819a49292c42251ca23e37e88b47a4))
* close redaction gaps in the JSON, YAML and env format walkers ([#100](https://github.com/krypsis-io/wick/issues/100)) ([29186d0](https://github.com/krypsis-io/wick/commit/29186d0aa7d5daae312ecb1c9509c285a5b3b7ab))
* close redaction gaps in the proxy log stream and token mapping ([#98](https://github.com/krypsis-io/wick/issues/98)) ([506128c](https://github.com/krypsis-io/wick/commit/506128c0b16a5ceb2922e86061cc4a3a3c5296e9))
* harden the agent proxy limits and file handling ([#101](https://github.com/krypsis-io/wick/issues/101)) ([21726b0](https://github.com/krypsis-io/wick/commit/21726b06643c1ff5d7946ca208a45cf8b7498675))
* mask Helm release data in ConfigMaps for the agent proxy ([#93](https://github.com/krypsis-io/wick/issues/93)) ([2e66439](https://github.com/krypsis-io/wick/commit/2e66439d24fd7217cc4bff4d42b571a5990c040f))
* parse the last-applied annotation when redacting Secrets ([#57](https://github.com/krypsis-io/wick/issues/57)) ([#73](https://github.com/krypsis-io/wick/issues/73)) ([5e546eb](https://github.com/krypsis-io/wick/commit/5e546ebb09d76d3608c3c2d8e3615c87b139b796))


### Performance Improvements

* compile the embedded detection rules once ([#79](https://github.com/krypsis-io/wick/issues/79)) ([06f0a9e](https://github.com/krypsis-io/wick/commit/06f0a9e9aa745989ce9f13a461ac06d2e628e862))
* make redaction time linear in input size ([#102](https://github.com/krypsis-io/wick/issues/102)) ([09735a1](https://github.com/krypsis-io/wick/commit/09735a17e2ad4e131ee55bfac6d10f1153aa90ad))


### Dependencies

* Update kubernetes monorepo to v0.37.3 ([#81](https://github.com/krypsis-io/wick/issues/81)) ([3b3f9eb](https://github.com/krypsis-io/wick/commit/3b3f9ebb6bc9c981947415c34b66d9648336a85f))
* Update module github.com/go-logr/logr to v1.4.4 ([#89](https://github.com/krypsis-io/wick/issues/89)) ([8533a22](https://github.com/krypsis-io/wick/commit/8533a228e7398ac502da6a8e7454e0eba22be770))
* Update module github.com/spf13/pflag to v1.1.0 ([#92](https://github.com/krypsis-io/wick/issues/92)) ([249f3d3](https://github.com/krypsis-io/wick/commit/249f3d3aece32710f753cc4b718ded85b21ef436))
* Update module golang.org/x/sys to v0.51.0 ([#103](https://github.com/krypsis-io/wick/issues/103)) ([4ec3a12](https://github.com/krypsis-io/wick/commit/4ec3a1231ecdd320264b5e355455b1004aac4f58))


### Documentation

* add the Claude Code hook design ([#94](https://github.com/krypsis-io/wick/issues/94)) ([d678a29](https://github.com/krypsis-io/wick/commit/d678a29ece852f717fd2755cf1b77c09d13adceb))

## [0.5.1](https://github.com/krypsis-io/wick/compare/v0.5.0...v0.5.1) (2026-12-05)


### Dependencies

* Update module golang.org/x/sys to v0.50.0 ([#66](https://github.com/krypsis-io/wick/issues/66)) ([7f8cfbf](https://github.com/krypsis-io/wick/commit/7f8cfbfdf7829e5bfaa558a5e127a65ae7414139))
* Update module golang.org/x/term to v0.48.0 ([#68](https://github.com/krypsis-io/wick/issues/68)) ([d094df9](https://github.com/krypsis-io/wick/commit/d094df9b9daa1c548ff7af1dadf5282fb93c2b74))

## [0.5.0](https://github.com/krypsis-io/wick/compare/v0.4.0...v0.5.0) (2026-10-25)


### Features

* change the license from AGPL-3.0 to Apache-2.0 ([#54](https://github.com/krypsis-io/wick/issues/54)) ([5e0f4a5](https://github.com/krypsis-io/wick/commit/5e0f4a50d8beb017fc75319b9166f5752f8b10e6))
* keep the tokenize key in the system keychain and add to one token map ([#53](https://github.com/krypsis-io/wick/issues/53)) ([9e724a3](https://github.com/krypsis-io/wick/commit/9e724a333b0c7288f09f2c7cd58e984aff159741))
* remind on stderr that redaction is best-effort ([#42](https://github.com/krypsis-io/wick/issues/42)) ([ada114b](https://github.com/krypsis-io/wick/commit/ada114b1e38ec5eb6c41b8c1fb653398cf82f84d))
* show the best-effort reminder once per machine, in a terminal only ([#49](https://github.com/krypsis-io/wick/issues/49)) ([0dd06b6](https://github.com/krypsis-io/wick/commit/0dd06b6373554bd27b43f5d4ec2f5661f057ca10))


### Bug Fixes

* catch private keys inside JSON/YAML values and column-aligned env values ([#44](https://github.com/krypsis-io/wick/issues/44)) ([dfc4111](https://github.com/krypsis-io/wick/commit/dfc411167f598311977c079c58644be95c3744ab))
* exit 1 from --tokenize when it redacts values ([#48](https://github.com/krypsis-io/wick/issues/48)) ([294bfa3](https://github.com/krypsis-io/wick/commit/294bfa32a46d3421b60392651ba09a33cc53f9f1))
* exit 2 on errors so scripts can tell them apart from findings ([#51](https://github.com/krypsis-io/wick/issues/51)) ([237b489](https://github.com/krypsis-io/wick/commit/237b4895b8983a29fc3631b7840fd66f72f7a30e))
* redact credentials in Authorization, Cookie and API key headers ([#50](https://github.com/krypsis-io/wick/issues/50)) ([f34526e](https://github.com/krypsis-io/wick/commit/f34526e2e8fbd0aa580dc95990c4cfc1ee8ebcc5))
* redact URL passwords and Kubernetes Secret values ([#46](https://github.com/krypsis-io/wick/issues/46)) ([3ac0a6c](https://github.com/krypsis-io/wick/commit/3ac0a6c4acb2a1bb50201731a8dbe4a3d5c9804d))
* rehydrate JSON and YAML into valid documents ([#45](https://github.com/krypsis-io/wick/issues/45)) ([3de0b2b](https://github.com/krypsis-io/wick/commit/3de0b2b9d5421545c98658648124b31e9dd97633))
* stop reporting hex strings and IDs as US phone numbers ([#52](https://github.com/krypsis-io/wick/issues/52)) ([3010364](https://github.com/krypsis-io/wick/commit/3010364b34c99f19ff25a33a8dc6beb3f34ee909))


### Documentation

* remove the CLA requirement and fix stale metadata ([#41](https://github.com/krypsis-io/wick/issues/41)) ([91ad3e4](https://github.com/krypsis-io/wick/commit/91ad3e490e33d63c358ba268f50f8aa0d9e23b6e))
* rewrite the README to be easier to follow ([#47](https://github.com/krypsis-io/wick/issues/47)) ([a3ff365](https://github.com/krypsis-io/wick/commit/a3ff3658dd239e365a775ecf33659e42b2156a00))

## [0.3.1](https://github.com/krypsis-io/wick/compare/v0.3.0...v0.3.1) (2026-08-12)

## [0.3.0](https://github.com/krypsis-io/wick/compare/v0.2.0...v0.3.0) (2026-07-31)

## [0.2.0](https://github.com/krypsis-io/wick/compare/v0.1.12...v0.2.0) (2026-07-29)

## [0.1.12](https://github.com/krypsis-io/wick/compare/v0.1.11...v0.1.12) (2026-07-05)

## [0.1.11](https://github.com/krypsis-io/wick/compare/v0.1.10...v0.1.11) (2026-07-03)

## [0.1.10](https://github.com/krypsis-io/wick/compare/v0.1.9...v0.1.10) (2026-06-24)

## [0.1.9](https://github.com/krypsis-io/wick/compare/v0.1.8...v0.1.9) (2026-06-23)

## [0.1.8](https://github.com/krypsis-io/wick/compare/v0.1.7...v0.1.8) (2026-06-17)

## [0.1.7](https://github.com/krypsis-io/wick/compare/v0.1.6...v0.1.7) (2026-06-12)

## [0.1.6](https://github.com/krypsis-io/wick/compare/v0.1.5...v0.1.6) (2026-05-02)

## [0.1.5](https://github.com/krypsis-io/wick/compare/v0.1.4...v0.1.5) (2026-04-14)

## [0.1.4](https://github.com/krypsis-io/wick/compare/v0.1.3...v0.1.4) (2026-04-04)

## [0.1.3](https://github.com/krypsis-io/wick/compare/v0.1.2...v0.1.3) (2026-04-04)

## [0.1.2](https://github.com/krypsis-io/wick/compare/v0.1.1...v0.1.2) (2026-04-04)

### Bug Fixes

* detect multiline secrets (PEM private key blocks) ([#7](https://github.com/krypsis-io/wick/issues/7)) ([27405a7](https://github.com/krypsis-io/wick/commit/27405a79f58b790b1d7ca5445251662eb3760f25))

## [0.1.1](https://github.com/krypsis-io/wick/compare/v0.1.0...v0.1.1) (2026-03-28)

### Code Refactoring

* reduce cmd complexity and release refactors ([#3](https://github.com/krypsis-io/wick/issues/3)) ([2e148fe](https://github.com/krypsis-io/wick/commit/2e148fe4edaa0cbc3f6b430b22201e4909be6519))

# [0.1.0](https://github.com/krypsis-io/wick/compare/v0.0.0...v0.1.0) (2026-03-28)


### Features

* wick v0.1 — zero-config secret and PII redaction engine ([#1](https://github.com/krypsis-io/wick/issues/1)) ([76d6522](https://github.com/krypsis-io/wick/commit/76d6522d5614f6e65519def4a081423c7e7b29a0))
