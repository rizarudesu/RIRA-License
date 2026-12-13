// SPDX-License-Identifier: MIT
// A mobile consumer provides fetch without the browser DOM or WebCrypto types.
import { RiraLicense, type RiraLicenseOptions } from '../dist/react-native/src/index.js';

declare global {
	function fetch(url: string): Promise<unknown>;
}

declare const getRandomValues: (bytes: Uint8Array) => Uint8Array;
const options: RiraLicenseOptions = { productId: 'studio', getRandomValues };
const client = new RiraLicense(options);
void client.validate({ licenseKey: 'test' });
