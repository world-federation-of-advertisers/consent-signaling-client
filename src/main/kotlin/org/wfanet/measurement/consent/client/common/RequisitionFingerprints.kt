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

import com.google.protobuf.ByteString
import org.wfanet.measurement.common.crypto.Hashing

/**
 * Computes the fingerprint of a `Requisition`, which the DataProvider sends when fulfilling it and
 * the Duchy computes independently from what the Kingdom provides.
 *
 * @param serializedMeasurementSpec the serialized `MeasurementSpec` of the `Requisition`
 * @param requisitionSpecHash SHA-256 hash of the `RequisitionSpec` bytes the DataProvider receives
 */
fun computeRequisitionFingerprint(
  serializedMeasurementSpec: ByteString,
  requisitionSpecHash: ByteString,
): ByteString {
  return Hashing.hashSha256(serializedMeasurementSpec.concat(requisitionSpecHash))
}
