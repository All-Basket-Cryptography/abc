import { testArgon2id } from '../../../../../internal/providers/ecmascript/conformance.mjs';
import * as implementation from './argon2id.mts';

testArgon2id(implementation);
