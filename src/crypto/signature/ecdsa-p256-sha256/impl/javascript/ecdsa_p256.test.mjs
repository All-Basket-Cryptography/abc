import { testEcdsaP256 } from '../../../../../internal/providers/ecmascript/conformance.mjs';
import * as implementation from './ecdsa_p256.mjs';

testEcdsaP256(implementation);
