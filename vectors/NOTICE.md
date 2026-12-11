# Notice for `slh_dsa_sha2_256s_acvp.json`

**Source:** NIST ACVP-Server, tag `v1.1.0.42`,
`gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json`
(<https://github.com/usnistgov/ACVP-Server>). The SHA-256 of each source file is
recorded in the vector file's `source_sha256` field.

The National Institute of Standards and Technology (NIST) is the source of these
test vectors.

**Modifications (2026-12-11):** this file is an extract, not a copy. Only the
test cases for parameter set SLH-DSA-SHA2-256s with the external, pure (no
pre-hash) signature interface were kept: all 10 keyGen cases, the first 3 sigGen
cases of each of the deterministic and randomized groups, and all 14 sigVer
cases. Fields not needed for these tests were dropped, test cases were flattened
into three lists, provenance fields were added, and the JSON was re-serialized
without whitespace. Values of the retained fields were not changed.

The ACVP-Server notice, reproduced in full as it requires:

---

NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software. 

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
