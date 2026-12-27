import { cookies } from 'next/headers.js'
import { getCookieExpiration, type IncomingAuthType } from 'payload'

type Args = {
	authConfig: Omit<IncomingAuthType, 'cookies'> & Required<Pick<IncomingAuthType, 'cookies'>>
	cookiePrefix: string
	token: string
}

/**
 * Set token cookie
 *
 * @public
 * @async
 *
 * @param param0 - Parameters to set
 *
 * @returns The name of token cookie
 */
export async function setTokenCookie({ authConfig, cookiePrefix, token }: Args): Promise<string> {
	const sameSite =
		typeof authConfig.cookies.sameSite === 'string'
			? (authConfig.cookies.sameSite.toLocaleLowerCase() as 'lax' | 'none' | 'strict')
			: authConfig.cookies.sameSite
				? 'strict'
				: undefined

	const cookieStore = await cookies()

	const cookieName = `${cookiePrefix}-token`

	cookieStore.set(cookieName, token, {
		domain: authConfig.cookies.domain ?? undefined,
		expires: getCookieExpiration({
			seconds: authConfig.tokenExpiration || 7200,
		}),
		httpOnly: true,
		path: '/',
		sameSite,
		secure: authConfig.cookies.secure,
	})

	return cookieName
}
