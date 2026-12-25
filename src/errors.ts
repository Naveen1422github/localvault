export type ErrorCode =
  | 'not_found' | 'exists' | 'cycle' | 'forbidden' | 'invalid_name' | 'pending'
  | 'has_children' | 'invalid_input' | 'locked' | 'no_key' | 'bad_code' | 'newer_format' | 'bad_file';

export class VaultError extends Error {
  constructor(public code: ErrorCode, message: string) {
    super(message);
    this.name = 'VaultError';
  }
}
