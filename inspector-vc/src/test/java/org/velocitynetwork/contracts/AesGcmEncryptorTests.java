package org.velocitynetwork.contracts;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

public class AesGcmEncryptorTests {

	@Test
	void encryptPrefixesSaltIvAndTag() throws Exception {
		byte[] plain = "credential".getBytes(StandardCharsets.UTF_8);
		byte[] encrypted = AesGcmEncryptor.encrypt(plain, "secret");
		// salt (64) + iv (16) + tag slot (16) + ciphertext, which GCM ends with its own 16-byte tag
		assertEquals(64 + 16 + 16 + plain.length + 16, encrypted.length);
	}

	@Test
	void encryptUsesFreshSaltAndIvEachTime() throws Exception {
		byte[] plain = "credential".getBytes(StandardCharsets.UTF_8);
		byte[] first = AesGcmEncryptor.encrypt(plain, "secret");
		byte[] second = AesGcmEncryptor.encrypt(plain, "secret");
		assertFalse(Arrays.equals(Arrays.copyOf(first, 80), Arrays.copyOf(second, 80)));
	}
}
