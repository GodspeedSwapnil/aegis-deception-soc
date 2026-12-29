import assert from "node:assert/strict";
import { test } from "node:test";
import { defaults, modes, pages, themes, trapInfo } from "../src/console/model.ts";
import { glyphs } from "../src/console/pixels.ts";
import { sprites } from "../src/console/sprites.ts";

test("Pixel is the default without changing the six palette indices", () => {
  assert.equal(defaults.pixel, true);
  assert.equal(themes[defaults.theme][0], "Ultraviolet");
  assert.equal(themes.length, 6);
  const prior = { theme: 3, grid: false };
  assert.deepEqual([({...defaults, ...prior}).pixel, themes[prior.theme][0]], [true, "Solar Flare"]);
});

test("every navigation page, trap and response has a dedicated pixel glyph", () => {
  const library = [...pages, ...Object.values(trapInfo), ...Object.values(modes)];
  for (const [, key] of library) assert.ok(Object.hasOwn(glyphs,key),key);
  for (const [name,d] of Object.entries(glyphs)) {
    const runs = [...d.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+Z/g)];
    assert.ok(runs.length, name);
    for (const [,x,y,w] of runs) assert.ok(+x + +w <= 12 && +y < 12, name);
  }
});

test("map and counter sprites use bounded integer pixel runs", () => {
  for (const [name,sprite] of Object.entries(sprites)) {
    assert.ok(sprite.paths.length >= 4, name);
    for (const [paint, path] of sprite.paths) {
      assert.match(paint, /^(#[a-f0-9]{6}|var\(--[a-z-]+\))$/i);
      const runs = [...path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+Z/g)];
      assert.equal(runs.map(m=>m[0]).join(""),path);
      for(const [,x,y,w] of runs) assert.ok(+x + +w <= sprite.width && +y < sprite.height, name);
    }
  }
});
