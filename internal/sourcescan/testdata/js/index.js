#!/usr/bin/env node
const merge = require('lodash/merge');
const name = process.argv[2];
merge({}, require(name));
