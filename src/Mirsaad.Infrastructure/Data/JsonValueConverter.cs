using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Mirsaad.Infrastructure.Data;

/// <summary>
/// Stores a small value as JSON in one column. Used for the correlation findings kept on an
/// incident and the token kinds a playbook covers: both are read whole and never queried inside.
/// </summary>
public sealed class JsonValueConverter<T> : ValueConverter<T, string>
    where T : class
{
    private static T Deserialize(string json) =>
        JsonSerializer.Deserialize<T>(json, Options) ?? throw new InvalidOperationException("Stored JSON was null.");

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public JsonValueConverter()
        : base(
            value => JsonSerializer.Serialize(value, Options),
            json => Deserialize(json))
    {
    }
}

public sealed class JsonValueComparer<T> : ValueComparer<T>
    where T : class
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public JsonValueComparer()
        : base(
            (left, right) => JsonSerializer.Serialize(left, Options) == JsonSerializer.Serialize(right, Options),
            value => JsonSerializer.Serialize(value, Options).GetHashCode(),
            value => JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(value, Options), Options)!)
    {
    }
}

public sealed class ReplayKey
{
    private ReplayKey()
    {
    }

    public ReplayKey(string key, DateTime seenAt)
    {
        Key = key;
        SeenAt = seenAt;
    }

    public string Key { get; private set; } = string.Empty;

    public DateTime SeenAt { get; private set; }
}
