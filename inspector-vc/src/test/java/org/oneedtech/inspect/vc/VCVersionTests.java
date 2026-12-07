package org.oneedtech.inspect.vc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.vc.VerifiableCredential.VCVersion;

import com.fasterxml.jackson.databind.ObjectMapper;

public class VCVersionTests {
	private static final ObjectMapper mapper = new ObjectMapper();

	@Test
	void missingContextIsRejected() {
		assertThrows(IllegalArgumentException.class, () -> VCVersion.of(null));
	}

	@Test
	void credentialsV2ContextGivesVcdm2() throws Exception {
		assertEquals(VCVersion.VCDMv2p0,
				VCVersion.of(mapper.readTree("[\"https://www.w3.org/ns/credentials/v2\"]")));
	}

	@Test
	void otherContextGivesVcdm11() throws Exception {
		assertEquals(VCVersion.VCDMv1p1,
				VCVersion.of(mapper.readTree("\"https://www.w3.org/2018/credentials/v1\"")));
	}
}
