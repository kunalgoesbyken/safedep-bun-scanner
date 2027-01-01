# safedep-bun-scanner

Blocks known malware during `bun install`, using [SafeDep](https://safedep.io)'s free community API. No account, no API key, no dependencies.

![safedep-bun-scanner running](demo.gif)

Replay of a real run with the waiting time cut. [Video with pause](demo.mp4).

It is an answer to [safedep/pmg#66](https://github.com/safedep/pmg/issues/66), which asks for a Bun security provider on top of the API that PMG uses. An independent project, not made by SafeDep.

## Use it

```
bun add -d github:kunalgoesbyken/safedep-bun-scanner
```

Then in `bunfig.toml`:

```toml
[install.security]
scanner = "safedep-bun-scanner"
```

Every `bun install` and `bun add` in the project on your machine now goes through it. For teammates and CI to get it from a fresh clone it has to come from npm, see [Limits](#limits).

To see it block something, `bun add safedep-test-pkg@0.1.3`. That is SafeDep's own harmless package, flagged on purpose for testing.

## What it does

| SafeDep says | Result |
|---|---|
| confirmed malware | install stops |
| suspicious, not confirmed | Bun asks you, and stops when there is no terminal |
| clean | installs |
| not analysed yet | installs, and the count is printed |
| no answer after 3 tries | installs, with a message (about 30 seconds at worst if SafeDep is down) |

These match PMG's defaults. `SAFEDEP_PARANOID=1` is the strict mode: suspicious packages and missing answers stop the install too.

The "not analysed yet" count is printed because those packages were not vouched for. On `express`, `next@15.1.0` and `eslint@9` together, 148 of 204 packages had been analysed and 56 had not. The scan took about 2 seconds.

Only packages that come from registry.npmjs.org are looked up, so names of private packages are never sent out. Git, local and private registry packages are counted as not checked.

## Limits

- It catches what SafeDep already knows. PMG also has a cooldown for new versions and a sandbox, and this has neither.
- On a fresh clone Bun only fetches the scanner by itself when the scanner comes from an npm registry. Installed from GitHub, a clean `bun install` stops with `SecurityScannerNotInDependencies`. I tested the registry case with a local registry and it works, including in CI mode. It is not on npm because that name should belong to SafeDep.
- Tested with Bun 1.4.5 on Windows.
