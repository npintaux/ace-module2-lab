/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isMalicious (input: string): boolean {
  let decoded = input

  // Decode ES6 Unicode code point escapes: \u{XXXX} or \u{X} etc.
  decoded = decoded.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => {
    try {
      return String.fromCodePoint(parseInt(hex, 16))
    } catch {
      return ''
    }
  })

  // Decode Unicode escapes: \uXXXX
  decoded = decoded.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => {
    try {
      return String.fromCharCode(parseInt(hex, 16))
    } catch {
      return ''
    }
  })

  // Decode Hex escapes: \xXX
  decoded = decoded.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => {
    try {
      return String.fromCharCode(parseInt(hex, 16))
    } catch {
      return ''
    }
  })

  // Decode Octal escapes: \XXX or \XX or \X
  decoded = decoded.replace(/\\([0-7]{1,3})/g, (_, octal) => {
    try {
      return String.fromCharCode(parseInt(octal, 8))
    } catch {
      return ''
    }
  })

  const blockedKeywords = [
    'this',
    'self',
    'window',
    'global',
    'globalthis',
    'constructor',
    '__proto__',
    'prototype',
    'process',
    'require',
    'child_process',
    'exec',
    'spawn',
    'fork',
    'fs',
    'function',
    'eval',
    'import',
    'mainmodule',
    'object',
    'reflect',
    'proxy',
    'symbol',
    'error',
    'arguments',
    'callee',
    'caller'
  ]

  const lowerInput = decoded.toLowerCase()
  for (const keyword of blockedKeywords) {
    if (lowerInput.includes(keyword)) {
      return true
    }
  }

  const bracketAccessRegex = /[a-zA-Z0-9_$)\]}"'\x60]\s*\[/
  if (bracketAccessRegex.test(decoded)) {
    return true
  }

  return false
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      let orderLinesData = body.orderLinesData || ''
      if (typeof orderLinesData !== 'string') {
        orderLinesData = JSON.stringify(orderLinesData)
      }
      try {
        if (isMalicious(orderLinesData)) {
          throw new Error('Dangerous payload detected')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
