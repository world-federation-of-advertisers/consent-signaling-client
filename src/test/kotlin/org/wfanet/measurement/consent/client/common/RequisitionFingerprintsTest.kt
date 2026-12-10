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

  companion object {
    private val SERIALIZED_MEASUREMENT_SPEC: ByteString = "MeasurementSpec".toByteStringUtf8()
    private val REQUISITION_SPEC_HASH: ByteString =
      Hashing.hashSha256("RequisitionSpec".toByteStringUtf8())
  }
}
