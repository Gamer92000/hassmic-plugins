<!-- A plugin entered, or a version of one added: README.md "An entry" says what an entry holds. -->

- [ ] `plugins/<id>.json`: the entry, its versions from `python3 tools/index.py entry <id>-<version>.hmp`
- [ ] A plugin entered for the first time: its row in README.md's Plugins table (its `name`, a short line of what it
      is, its `tier`, and `[<repository>](<source>)`); `make check` fails without it
- [ ] `make check` passes
