---
license: apache-2.0
pipeline_tag: text-generation
library_name: transformers
tags:
  - freeharbour
  - example
  - demo
language:
  - en
---

# tiny-model (Freeharbour example)

This is a demo model directory. It exists so the CLI push and pull flow can
be tested end to end without downloading real weights.

The weights file is placeholder bytes. It is clearly labelled demo data.
It does not generate text. It is not a trained model.

What is real here is the shape of the repo:

- `README.md` with YAML frontmatter. Licence, pipeline tag, tags.
- `config.json` with a small model config.
- `model.safetensors` placeholder bytes, labelled demo.
- `tokenizer.json` stub with a tiny vocabulary.

Try it:

```sh
freeharbour init
freeharbour push examples/tiny-model --name you/tiny-model
freeharbour search tiny-model
freeharbour pull you/tiny-model
```

Licence: Apache-2.0, same as the frontmatter says. Copy this directory as
the starting point for a real model card.
