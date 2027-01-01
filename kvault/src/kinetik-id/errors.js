export class IdentityError extends Error {
  constructor(code, message, status = 400) {
    super(message);
    this.name = 'IdentityError';
    this.code = code;
    this.status = status;
  }
}

export const Errors = {
  invalidInput: (message = 'Invalid request') => new IdentityError('INVALID_INPUT', message, 400),
  conflict: (message = 'Resource already exists') => new IdentityError('CONFLICT', message, 409),
  unauthenticated: (message = 'Authentication required') => new IdentityError('UNAUTHENTICATED', message, 401),
  forbidden: (message = 'Access denied') => new IdentityError('FORBIDDEN', message, 403),
  notFound: (message = 'Not found') => new IdentityError('NOT_FOUND', message, 404),
  rateLimited: () => new IdentityError('RATE_LIMITED', 'Too many attempts; try again later', 429),
  mfaRequired: () => new IdentityError('MFA_REQUIRED', 'Multi-factor authentication is required', 403),
};
