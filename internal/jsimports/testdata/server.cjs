#!/usr/bin/env node
'use strict'

const express = require('express')
const { merge, get: read } = require('lodash')
const {
  template,
} = require("lodash/fp")

function load(name) {
  return require(name)
}

function plugin(require) {
  return require('ghost')
}

module.exports = function start(config) {
  const app = express()
  app.use(
    merge(
      {},
      read(config, 'app'),
    ),
  )
  return load('x') || plugin(() => template)
}
