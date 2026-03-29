import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const Ajv2020 = require("ajv/dist/2020").default;
const addFormats = require("ajv-formats").default;

export const ajv = new Ajv2020({
  allErrors: true,
  strict: true,
  allowUnionTypes: false
});

addFormats(ajv);
