// How many shared cases there are: node conformance/count.mjs
import { readFileSync } from "node:fs";

const cases = JSON.parse(readFileSync(new URL("./guards-md-v1/fixtures.json", import.meta.url), "utf8"));
console.log(Object.values(cases).filter(Array.isArray).reduce((n, list) => n + list.length, 0));
