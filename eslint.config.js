import globals from 'globals'
import neostandard, { resolveIgnoresFromGitignore } from 'neostandard'

export default [
  ...neostandard({
    ignores: resolveIgnoresFromGitignore()
  }),
  {
    files: ['public/js/**/*.js'],
    languageOptions: {
      globals: {
        ...globals.browser
      }
    }
  },
  {
    files: ['public/sw.js'],
    languageOptions: {
      globals: {
        ...globals.serviceworker
      }
    }
  },
  {
    files: ['public/js/worker.js'],
    languageOptions: {
      globals: {
        ...globals.worker
      }
    }
  },
  {
    files: ['cloudflare/**/*.js'],
    languageOptions: {
      globals: {
        ...globals.worker,
        WebSocketPair: 'readonly'
      }
    }
  }
]
