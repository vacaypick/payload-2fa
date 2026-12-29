import type { I18nClient } from '@payloadcms/translations'
import type { BasePayload, PayloadHandler } from 'payload'

import type { CustomTranslationsKeys, CustomTranslationsObject } from '../i18n/types.js'
import type { PayloadTOTPConfig, UserWithTotp } from '../types.js'

import jwt from 'jsonwebtoken'

import { setCookie } from '../setCookie.js'
import { setTokenCookie } from '../setTokenCookie.js'
import { getTotpSecret } from '../utilities/getTotpSecret.js'
import { createTOTP, isValidToken } from '../utilities/totpUtils.js'
import { cookies } from 'next/headers.js'

export function verifyToken(pluginOptions: PayloadTOTPConfig) {
	const handler: PayloadHandler = async (req) => {
		const { payload, user } = req as unknown as {
			payload: BasePayload
			user: UserWithTotp
		}
		const i18n = req.i18n as unknown as I18nClient<
			CustomTranslationsObject,
			CustomTranslationsKeys
		>

		if (!user) {
			return Response.json({ message: i18n.t('error:unauthorized'), ok: false })
		}

		if (!user.hasTotp) {
			return Response.json({ message: i18n.t('error:unauthorized'), ok: false })
		}

		// eslint-disable-next-line @typescript-eslint/no-explicit-any
		let data: any

		try {
			data = req.json && (await req.json())
			// eslint-disable-next-line @typescript-eslint/no-unused-vars, no-empty
		} catch (err) {}

		if (typeof data !== 'object' || typeof data['token'] !== 'string') {
			return Response.json({ message: i18n.t('error:unspecific'), ok: false })
		}

		const totpSecret = await getTotpSecret({
			collection: pluginOptions.collection,
			payload,
			user,
		})

		const totp = createTOTP({ pluginOptions, secretBase32: totpSecret!, user })

		if (!isValidToken(totp, data['token'])) {
			return Response.json({ message: i18n.t('totpPlugin:setup:incorrectCode'), ok: false })
		}

		const cookieStore = await cookies()
		const token = cookieStore.get(`${payload.config.cookiePrefix}-token`)?.value as string

		if (!token) {
			return Response.json({ message: i18n.t('error:unauthorized'), ok: false })
		}

		try {
			const jwtPayload = jwt.verify(token, payload.secret, { complete: true })

			const accessToken = jwt.sign(
				{
					...(jwtPayload.payload as jwt.JwtPayload),
					is2FAVerified: true,
				},
				payload.secret,
				{ header: jwtPayload.header },
			)

			const collection = payload.collections[pluginOptions.collection]

			// Set cookie
			await setTokenCookie({
				authConfig: collection.config.auth,
				cookiePrefix: payload.config.cookiePrefix,
				token: accessToken,
			})

			const extended = pluginOptions.afterTotpValidate
				? await pluginOptions.afterTotpValidate(accessToken, req)
				: undefined

			return Response.json({
				ok: true,
				data: {
					accessToken,
					expiration: (jwtPayload.payload as jwt.JwtPayload).exp,
					...(extended ?? {}),
				},
			})

			// eslint-disable-next-line @typescript-eslint/no-unused-vars
		} catch (err) {
			return Response.json({ message: i18n.t('error:unauthorized'), ok: false })
		}
	}

	return handler
}

export interface IResponse {
	message?: string
	ok: boolean
}
