import type { AuthStrategy } from 'payload'

import jwt from 'jsonwebtoken'
import { cookies, headers } from 'next/headers.js'

import { getTotpSecret } from './utilities/getTotpSecret.js'
import { resolvePluginOptions } from './utilities/totpUtils.js'

export const strategy: AuthStrategy = {
	name: 'totp',
	authenticate: async (args) => {
		const { payload } = args

		// Extract token from cookie
		const cookieStore = await cookies()
		let token = cookieStore.get(`${payload.config.cookiePrefix}-token`)?.value

		// Extract token from `authorization` header if not found in cookie
		if (!token) {
			const headerStore = await headers()
			token = headerStore.get('authorization')?.trim()?.split(' ')?.reverse()?.[0]
		}

		// Base case, no token found in neither cookie nor `authorization` header
		if (!token) {
			return {
				user: null,
			}
		}

		let userId: string
		let is2FAVerified: boolean | undefined

		try {
			const result = jwt.verify(token, payload.secret) as {
				id: string
				is2FAVerified?: boolean
			}

			userId = result.id
			is2FAVerified = result.is2FAVerified === true
			// eslint-disable-next-line @typescript-eslint/no-unused-vars
		} catch (err) {
			// TODO: Log it
			return {
				user: null,
			}
		}

		// Base case, not yet 2FA verified
		if (!is2FAVerified) {
			return {
				user: null,
			}
		}

		const originalStrategy = payload.authStrategies.find(
			(strategy) => strategy.name === 'local-jwt',
		)

		if (!originalStrategy) {
			return {
				user: null,
			}
		}

		const originalStrategyResult = await originalStrategy.authenticate(args)

		if (originalStrategyResult.user?.id === userId) {
			// Ensure the user still has TOTP configured; otherwise, do not honor the TOTP cookie
			const pluginOptions = resolvePluginOptions(payload)
			if (!pluginOptions) {
				return { user: null }
			}

			const secret = await getTotpSecret({
				collection: pluginOptions.collection,
				payload,
				user: originalStrategyResult.user,
			})

			if (!secret) {
				return { user: null }
			}

			return {
				user: {
					...originalStrategyResult.user,
					_strategy: 'totp',
				},
			}
		} else {
			return {
				user: null,
			}
		}
	},
}
