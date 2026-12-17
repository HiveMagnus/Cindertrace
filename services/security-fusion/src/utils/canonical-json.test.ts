import { describe, expect, it } from "vitest";
import { canonicalJson } from "./canonical-json.js";

/**
 * Stored event integrity hashes, rule definitions, lab records and the deletion receipt chain
 * are digests of this output. These strings are what the function wrote before it moved here;
 * any change to them breaks verification of stored records.
 */
describe("canonicalJson", () => {
  it("sorts object keys at every depth and keeps array order", () => {
    expect(canonicalJson({ b: [3, { z: true, a: null }], a: "x", "": 0 })).toBe(
      '{"":0,"a":"x","b":[3,{"a":null,"z":true}]}',
    );
  });

  it("orders keys with localeCompare, not by code unit", () => {
    expect(
      canonicalJson({ b: 1, B: 2, a: 3, A: 4, _x: 5, "1": 6, Z: 8, "z-1": 9, z_1: 10 }),
    ).toBe('{"_x":5,"1":6,"a":3,"A":4,"b":1,"B":2,"Z":8,"z_1":10,"z-1":9}');
  });

  it("writes scalars as JSON.stringify does", () => {
    expect(canonicalJson([1.5, -0, 1e21, 'quote"\\\n', "ünïcode ✓", false, null, NaN, Infinity])).toBe(
      '[1.5,0,1e+21,"quote\\"\\\\\\n","ünïcode ✓",false,null,null,null]',
    );
  });

  it("keeps its historical output for undefined values and dates", () => {
    expect(canonicalJson({ kept: undefined, list: [undefined, 1] })).toBe('{"kept":undefined,"list":[,1]}');
    expect(canonicalJson({ at: new Date("2026-12-17T00:00:00.000Z") })).toBe('{"at":{}}');
    expect(canonicalJson([{}, [], ""])).toBe('[{},[],""]');
    expect(canonicalJson(undefined)).toBeUndefined();
  });
});
