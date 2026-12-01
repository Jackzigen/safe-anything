#!/usr/bin/env node
'use strict'
const fs = require('node:fs')
const path = require('node:path')
const { spawnSync } = require('node:child_process')

const key = `${process.platform}-${process.arch}`
const exe = process.platform === 'win32' ? 'safe-anything.exe' : 'safe-anything'
const bin = path.join(__dirname, '..', 'binaries', key, exe)
if (!fs.existsSync(bin)) {
  console.error(
    `safe-anything: no prebuilt binary for ${key}.\n` +
      'Install it with Cargo instead: cargo install safe-anything',
  )
  process.exit(2)
}

const result = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit' })
if (result.error) {
  console.error(`safe-anything: ${result.error.message}`)
  if (result.error.code === 'ENOENT') {
    console.error(
      'The prebuilt binary could not start (on Alpine and other musl systems it needs glibc).\n' +
        'Install it with Cargo instead: cargo install safe-anything',
    )
  }
  process.exit(2)
}
if (result.signal) {
  process.kill(process.pid, result.signal)
}
process.exit(result.status ?? 1)
