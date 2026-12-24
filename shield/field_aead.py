"""Tink RAW AES256-GCM. No serialized keyset leaves process memory."""

from tink import aead, proto_keyset_format, secret_key_access
from tink.proto import aes_gcm_pb2, tink_pb2

aead.register()


def field_cipher(key: bytes) -> aead.Aead:
    """One storage version per primitive. Version is authenticated separately in AAD."""
    if len(key) != 32:
        raise ValueError("Expected a 256-bit data key")
    key_value = aes_gcm_pb2.AesGcmKey(version=0, key_value=key)
    wrapped = tink_pb2.KeyData(
        type_url="type.googleapis.com/google.crypto.tink.AesGcmKey",
        value=key_value.SerializeToString(),
        key_material_type=tink_pb2.KeyData.SYMMETRIC,
    )
    keyset = tink_pb2.Keyset(primary_key_id=1)
    keyset.key.add(
        key_id=1,
        status=tink_pb2.ENABLED,
        output_prefix_type=tink_pb2.RAW,
        key_data=wrapped,
    )
    return proto_keyset_format.parse(keyset.SerializeToString(), secret_key_access.TOKEN).primitive(
        aead.Aead
    )
