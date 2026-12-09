using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace Mirsaad.Domain.Tokens;

/// <summary>
/// SSH keys cannot carry a tag: the format is fixed and a modified key would not load. So an
/// SSH token is recognised by the SHA-256 fingerprint of its public key instead, which is the
/// same value an investigator reads out of an authorized_keys file.
/// </summary>
public static class SshKeyMaterial
{
    public const string Prefix = "SHA256:";

    public static string FingerprintFromPrivateKeyPem(string privateKeyPem)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(privateKeyPem);
        return FingerprintFromPublicKey(rsa.ExportSubjectPublicKeyInfo());
    }

    public static string FingerprintFromPublicKeyLine(string publicKeyLine)
    {
        var parts = publicKeyLine.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            throw new ArgumentException("Not an SSH public key line.", nameof(publicKeyLine));
        }

        return FingerprintFromBlob(Convert.FromBase64String(parts[1]));
    }

    public static string FingerprintFromPublicKey(byte[] subjectPublicKeyInfo)
    {
        // A SubjectPublicKeyInfo for RSA wraps the PKCS#1 key, so the modulus and exponent are
        // recovered from the inner sequence and re-encoded as an SSH wire blob.
        var reader = new AsnReader(subjectPublicKeyInfo, AsnEncodingRules.DER);
        var outer = reader.ReadSequence();
        outer.ReadEncodedValue(); // algorithm identifier
        var bitString = outer.ReadBitString(out _);
        var inner = new AsnReader(bitString, AsnEncodingRules.DER).ReadSequence();
        var modulus = inner.ReadIntegerBytes().ToArray();
        var exponent = inner.ReadIntegerBytes().ToArray();
        return FingerprintFromBlob(BuildBlob(modulus, exponent));
    }

    private static string FingerprintFromBlob(byte[] blob) =>
        Prefix + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');

    private static byte[] BuildBlob(byte[] modulus, byte[] exponent)
    {
        using var stream = new MemoryStream();
        WriteString(stream, "ssh-rsa");
        WriteMpint(stream, exponent);
        WriteMpint(stream, modulus);
        return stream.ToArray();
    }

    private static void WriteString(Stream stream, string value) => WriteBytes(stream, Encoding.ASCII.GetBytes(value));

    private static void WriteMpint(Stream stream, byte[] value)
    {
        var trimmed = value.SkipWhile(b => b == 0).ToArray();
        if (trimmed.Length == 0)
        {
            trimmed = [0];
        }

        if ((trimmed[0] & 0x80) != 0)
        {
            trimmed = [0, .. trimmed];
        }

        WriteBytes(stream, trimmed);
    }

    private static void WriteBytes(Stream stream, byte[] value)
    {
        var length = BitConverter.GetBytes(value.Length);
        if (BitConverter.IsLittleEndian)
        {
            Array.Reverse(length);
        }

        stream.Write(length);
        stream.Write(value);
    }
}
