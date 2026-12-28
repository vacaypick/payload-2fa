import type { TOTP } from 'otpauth'
import type { Access, CheckboxField, CollectionSlug, PayloadRequest, TypedUser } from 'payload'

export type PayloadTOTPConfig = {
	adminManageAccess?: Access
	collection: CollectionSlug
	disableAccessWrapper?: boolean
	disabled?: boolean
	forceSetup?: boolean
	totp?: Partial<Pick<TOTP, 'algorithm' | 'digits' | 'issuer' | 'period'>>
	userSpecificForceTotpField?: {
		access?: CheckboxField['access']
		enabled?: boolean
	}

	afterTotpValidate?: (
		accessToken: string,
		req: PayloadRequest,
	) => Promise<{ [key: string]: any } | undefined>
}

export type UserWithTotp = {
	forceTotp: boolean
	hasTotp: boolean
} & TypedUser
