// Copyright 2026 The Cross-Media Measurement Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package org.wfanet.measurement.consent.client.common

import com.google.common.truth.Truth.assertThat
import com.google.protobuf.ByteString
import com.google.protobuf.kotlin.toByteStringUtf8
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.JUnit4
import org.wfanet.measurement.common.HexString
import org.wfanet.measurement.common.crypto.Hashing

@RunWith(JUnit4::class)
class RequisitionFingerprintsTest {
  @Test
  fun `computeRequisitionFingerprint hashes the MeasurementSpec followed by the RequisitionSpec hash`() {
    val fingerprint: ByteString =
      computeRequisitionFingerprint(SERIALIZED_MEASUREMENT_SPEC, REQUISITION_SPEC_HASH)

    assertThat(fingerprint)
      .isEqualTo(Hashing.hashSha256(SERIALIZED_MEASUREMENT_SPEC.concat(REQUISITION_SPEC_HASH)))
  }

  @Test
  fun `computeRequisitionFingerprint differs for different RequisitionSpec hashes`() {
    val fingerprint: ByteString =
      computeRequisitionFingerprint(SERIALIZED_MEASUREMENT_SPEC, REQUISITION_SPEC_HASH)
    val otherFingerprint: ByteString =
      computeRequisitionFingerprint(
        SERIALIZED_MEASUREMENT_SPEC,
        Hashing.hashSha256("Other RequisitionSpec".toByteStringUtf8()),
      )

    assertThat(otherFingerprint).isNotEqualTo(fingerprint)
  }

  @Test
  fun `computeRequisitionFingerprint returns the expected fingerprint for fixed spec bytes`() {
    val requisitionSpecHash: ByteString =
      Hashing.hashSha256(KNOWN_SERIALIZED_REQUISITION_SPEC.bytes)

    val fingerprint: ByteString =
      computeRequisitionFingerprint(KNOWN_SERIALIZED_MEASUREMENT_SPEC.bytes, requisitionSpecHash)

    assertThat(requisitionSpecHash).isEqualTo(KNOWN_REQUISITION_SPEC_HASH.bytes)
    assertThat(fingerprint).isEqualTo(KNOWN_FINGERPRINT.bytes)
  }

  companion object {
    private val SERIALIZED_MEASUREMENT_SPEC: ByteString = "MeasurementSpec".toByteStringUtf8()
    private val REQUISITION_SPEC_HASH: ByteString =
      Hashing.hashSha256("RequisitionSpec".toByteStringUtf8())

    /**
     * Fixed spec bytes with their expected hashes, so that any implementation can check that it
     * computes the same fingerprint. The function does not parse the specs, so any bytes will do.
     */
    private val KNOWN_SERIALIZED_MEASUREMENT_SPEC =
      HexString("0A2012000000000000000000000000000000000000000000000000000000000000002A0408011001")
    private val KNOWN_SERIALIZED_REQUISITION_SPEC = HexString("0A0F0A0D64617461536F75726365732F31")
    private val KNOWN_REQUISITION_SPEC_HASH =
      HexString("5E336E66FA6EFAD0661D9227D73A0FCFCD98114AF0200E5BDA1B63D7673743B3")
    private val KNOWN_FINGERPRINT =
      HexString("82A9F685F99DD46F358C9B93FA5A0EE24EC141945C389516C27A991E80600AE6")
  }
}
