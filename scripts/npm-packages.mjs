import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const [version, binDirArg, outDirArg] = process.argv.slice(2)
if (!version || !binDirArg || !outDirArg) {
  console.error('usage: node scripts/npm-packages.mjs <version> <binaries dir> <out dir>')
  process.exit(2)
}
const binDir = path.resolve(binDirArg)
const outDir = path.resolve(outDirArg)
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const cargo = fs.readFileSync(path.join(root, 'Cargo.toml'), 'utf8')
const cargoVersion = cargo.match(/^version = "(.*)"/m)[1]
if (cargoVersion !== version) {
  console.error(`version ${version} does not match Cargo.toml ${cargoVersion}`)
  process.exit(1)
}

const platforms = ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64']

const exeOf = (key) => (key.startsWith('win32') ? 'safe-anything.exe' : 'safe-anything')
for (const key of platforms) {
  const from = path.join(binDir, `npm-${key}`, exeOf(key))
  if (!fs.existsSync(from)) {
    console.error(`missing binary for ${key}: ${from}`)
    process.exit(1)
  }
}
const inside = (dir, target) => {
  const rel = path.relative(dir, target)
  return (
    rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))
  )
}
const real = (target) => {
  const tail = []
  let head = target
  for (;;) {
    try {
      return path.join(fs.realpathSync(head), ...tail)
    } catch {
      const parent = path.dirname(head)
      if (parent === head) return target
      tail.unshift(path.basename(head))
      head = parent
    }
  }
}
const binaries = platforms.map((key) => path.join(binDir, `npm-${key}`, exeOf(key)))
const inputs = ['npm/safe-anything', 'README.md', 'LICENSE'].map((file) => path.join(root, file))
const realOut = real(outDir)
for (const keep of [root, process.cwd(), binDir, ...binaries, ...inputs]) {
  if (inside(outDir, keep) || inside(realOut, real(keep))) {
    console.error(`refusing to delete ${outDir}: it contains ${keep}`)
    process.exit(2)
  }
}

fs.rmSync(outDir, { recursive: true, force: true })
const pkgDir = path.join(outDir, 'safe-anything')
fs.cpSync(path.join(root, 'npm/safe-anything'), pkgDir, { recursive: true })
for (const key of platforms) {
  const exe = exeOf(key)
  const from = path.join(binDir, `npm-${key}`, exe)
  const to = path.join(pkgDir, 'binaries', key, exe)
  fs.mkdirSync(path.dirname(to), { recursive: true })
  fs.copyFileSync(from, to)
  fs.chmodSync(to, 0o755)
}
const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'))
pkg.version = version
fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify(pkg, null, 2) + '\n')
fs.copyFileSync(path.join(root, 'README.md'), path.join(pkgDir, 'README.md'))
fs.copyFileSync(path.join(root, 'LICENSE'), path.join(pkgDir, 'LICENSE'))

console.log(pkgDir)
