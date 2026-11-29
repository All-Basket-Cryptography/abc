import { testX25519 } from '../../../../../internal/providers/ecmascript/conformance.mjs';
import * as implementation from './x25519.mjs';

testX25519(implementation);
