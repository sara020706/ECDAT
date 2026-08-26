# ECDAT — Hardware Interface

Status: **contract defined (Stage 1); mock implementations land in Stage 3**
Phase 1 performs **no physical device communication**.
Last updated: 2026-08-25

---

## 1. Why this interface exists in Phase 1

Phase 1 talks to no hardware. The interface exists anyway so that Phase 2 can add real
ESP32, STM32, TPM, secure-element and HSM scanners **without modifying the evidence
model, the CBOM engine or the risk engine**.

The mechanism is simple: hardware scanners emit the same `CryptoEvidence` type as
source-code scanners. The core engine cannot tell the difference, and that is the
design.

```text
Python source ─┐
Java source    ├──→ CryptoEvidence ──→ Knowledge Base ──→ Risk ──→ CBOM
Firmware       │      (identical
ESP32 / TPM   ─┘       shape)
```

This is already tested, not merely intended:
`test_identical_observation_scores_identically_from_any_source` asserts that the same
RSA-2048 observation produces an identical score whether it arrives from source code, a
dependency manifest, firmware, mock hardware or simulated network evidence.

---

## 2. The contract

```python
class HardwareScanner(ABC):
    name: str
    device_type: str
    is_simulated: bool          # True for every Phase 1 implementation

    @abstractmethod
    def connect(self, target: str) -> DeviceConnection: ...

    @abstractmethod
    def get_device_info(self, conn: DeviceConnection) -> DeviceInfo: ...

    @abstractmethod
    def extract_firmware(self, conn: DeviceConnection) -> FirmwareImage | None: ...

    @abstractmethod
    def scan_crypto(self, conn: DeviceConnection) -> Iterable[CryptoEvidence]: ...

    def disconnect(self, conn: DeviceConnection) -> None: ...
```

`extract_firmware` may return `None`: many real devices cannot be read out, and a
scanner must be able to say "not available" rather than raise or fabricate. That
capability gap is itself reportable information.

`is_simulated` is not decoration — it propagates to `DeviceRecord.is_simulated` and
drives the mandatory `MOCK DEVICE` label.

---

## 3. Phase 1 implementations (Stage 3)

| Class | Emits | Contacts hardware |
|---|---|---|
| `MockHardwareScanner` | Generic device evidence | No |
| `MockESP32Scanner` | ESP32 accelerator + secure-boot signature evidence | No |
| `MockSTM32Scanner` | STM32 crypto peripheral evidence | No |

All emit `detection_method: "mock"`, which sets `CryptoEvidence.is_simulated` and
propagates through the CBOM entry to the UI. A user cannot mistake mock evidence for a
real device reading.

---

## 4. Phase 2 additions

Adding a real scanner means writing one class and registering it. No change to
`app/models/`, `app/cbom/`, `app/risk/` or `app/knowledge/`.

| Class | Transport | Notes |
|---|---|---|
| `ESP32Scanner` | USB serial / esptool | Read-only flash access; never write |
| `STM32Scanner` | ST-LINK / SWD | Read-only |
| `TPMScanner` | TSS / `tpm2-tools` | Capability query only |
| `SecureElementScanner` | I²C / SPI | Capability query only |
| `HSMScanner` | PKCS#11 | Capability and key **metadata** only |

### 4.1 Non-negotiable Phase 2 constraints

- **Never extract private key material.** ECDAT reports that a key exists, its
  algorithm, its parameters and where it lives. Reading out secrets would make ECDAT
  itself a liability, and for an HSM it is contrary to the device's purpose.
- **Read-only by default.** No flash writes, no firmware updates, no configuration
  changes. A discovery tool that modifies a device is no longer a discovery tool.
- **Explicit authorisation per device.** Physical access is not authorisation.
- **Fail visibly.** A device that cannot be read produces a `requires_review` finding,
  not silence and not an assumption.

---

## 5. Hardware knowledge

`knowledge/hardware/` interprets device evidence: `tpm.json`,
`secure_elements.json` (ESP32, STM32, generic secure element), `hsm.json`.

Two fields carry deliberate nuance:

- **`pqc_capable: null`** means ECDAT has not established this — distinct from `false`
  (established as unsupported). For a generic HSM, support varies by vendor, model and
  firmware, so ECDAT does not assert it.
- **`firmware_updatable`** is the field that matters most for migration planning. A
  discrete TPM generally cannot gain post-quantum algorithms through a firmware
  update; a typical secure element cannot be updated at all. Those devices are the
  **longest-lead items** in a PQC transition, because migration means hardware
  replacement rather than a software change.

Entries are **class-level**, not per-part. A specific model may differ; device-specific
claims require vendor verification, and the datasets say so.

---

## 6. Reporting hardware findings

Hardware evidence flows through the standard pipeline, with `source_type: "hardware"`
and `locator` naming the device rather than a file path:

```json
{
  "source_type": "hardware",
  "locator": "esp32-gateway-01",
  "component": "field-gateway",
  "algorithm": "ECDSA",
  "curve": "P-256",
  "usage": "signature",
  "key_size": 256,
  "detection_method": "mock",
  "raw_evidence": "secure boot signature scheme: ECDSA P-256",
  "confidence": 1.0,
  "rule_id": "HW-MOCK-SECUREBOOT-001"
}
```

Assessment then proceeds exactly as for source code — with one contextual difference
worth noting: a secure-boot signing key on a non-updatable device typically carries
`data_lifetime: long` and high `migration_complexity`, because the device may be
deployed for a decade and cannot be re-keyed in the field. The risk model surfaces that
through asset context rather than through any hardware-specific special case.
