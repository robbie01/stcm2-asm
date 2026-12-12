STCM2 files disassembled with the `-j`/`--junk` flag should assemble identically to the original file.
Please raise an issue with the name of the game, console, and language if this is not the case.

Each parameter is three words. When the second and third words aren't the usual filler (`40000000` in `STCM2L` files),
they're printed as a hex suffix, e.g. `[global_data+468]{FFFFFF20 40000000}`. See
[neptools' STCM notes](https://github.com/u3shit/neptools/blob/master/doc/formats/stcm.md) for what's known about them
(`FFFFFF0x` reads the stack, `FFFFFF2x` reads a register).

Files in `asms` and `reasms` are ad-hoc scripts for my own use; I put them here because I'm lazy. Feel free to use/modify them, but no support will be provided.

## Known compatible games
- Edel Blume (PS2, Japan) (except for one script with no dialogue info)
- ROOT∞REXX (Vita, Japan)
- AMNESIA World (Switch, Japan)
- Cendrillon palikA (Switch, Japan)
- ColLar × MalicE (Switch, USA)

----

[*Psst...*](https://github.com/Brolijah/YACpkTool)
