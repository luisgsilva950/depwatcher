import { execSync } from 'node:child_process'
import { appendFileSync, lstatSync, readdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

const env = process.env
const operation = env.INPUT_OPERATION
const names = env.INPUT_NAME.trim().split(/\r?\n/)
const paths = env.INPUT_PATH.trim().split(/\r?\n/).map(path => {
  if (!path) throw new Error('Missing artifact path')
  return resolve(path)
})

// The runner supplies its artifact-service credentials to this action, not npm.
const { PATH, HOME, USERPROFILE, SystemRoot, TEMP, TMP, TMPDIR } = env
execSync('npm ci --ignore-scripts --no-audit --no-fund --prefer-offline', {
  cwd: import.meta.dirname,
  stdio: 'inherit',
  env: { PATH, HOME, USERPROFILE, SystemRoot, TEMP, TMP, TMPDIR },
})
const { default: client } = await import('@actions/artifact')

function collect(path) {
  const stat = lstatSync(path)
  if (stat.isFile()) return [path]
  if (!stat.isDirectory()) throw new Error(`Not a regular file or directory: ${path}`)
  return readdirSync(path).flatMap(entry => collect(join(path, entry)))
}

if (operation === 'upload' && names.length === 1) {
  const [name] = names
  const parent = dirname(paths[0])
  if (!paths.every(path => dirname(path) === parent)) {
    throw new Error('Upload paths must have a common parent')
  }
  const root = paths.length === 1 && lstatSync(paths[0]).isDirectory() ? paths[0] : parent
  const files = paths.flatMap(collect)
  if (!files.length) throw new Error(`No files for ${name}`)
  if (env.INPUT_OVERWRITE === 'true' && Number(env.GITHUB_RUN_ATTEMPT) > 1) {
    const { artifacts } = await client.listArtifacts()
    if (artifacts.some(item => item.name === name)) await client.deleteArtifact(name)
  }
  const { id } = await client.uploadArtifact(name, files, root)
  const url = `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}/artifacts/${id}`
  appendFileSync(env.GITHUB_OUTPUT, `artifact-id=${id}\nartifact-url=${url}\n`)
} else if (operation === 'download' && paths.length === 1) {
  const { artifacts } = await client.listArtifacts()
  for (const name of names) {
    const matches = artifacts.filter(item => item.name === name)
    if (matches.length !== 1) throw new Error(`Expected one ${name} in this run, found ${matches.length}`)
    const [{ id, digest }] = matches
    const result = await client.downloadArtifact(id, { path: paths[0], expectedHash: digest })
    if (result.digestMismatch) throw new Error(`Invalid digest for ${name}`)
  }
} else {
  throw new Error('Upload one named artifact or download to one directory')
}
