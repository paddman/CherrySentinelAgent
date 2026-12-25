using System.Xml;
using System.Xml.Linq;

namespace CherrySentinel.Core.Security;

/// <summary>Read named fields from sanitized event XML, including the UserData format of event 1102.</summary>
public static class WindowsEventData
{
    public static Dictionary<string, string> Parse(string xml)
    {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(xml)) return fields;

        try
        {
            using var input = new StringReader(xml);
            using var reader = XmlReader.Create(input, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
            var root = XElement.Load(reader);
            var ns = root.Name.Namespace;
            foreach (var data in root.Element(ns + "EventData")?.Elements(ns + "Data") ?? [])
            {
                if (data.Attribute("Name")?.Value is { Length: > 0 } name)
                    fields[name] = data.Value.Trim();
            }

            var cleared = root.Element(ns + "UserData")?.Elements()
                .FirstOrDefault(e => e.Name.LocalName == "LogFileCleared");
            if (cleared is not null)
            {
                foreach (var field in cleared.Elements())
                    fields[field.Name.LocalName] = field.Value.Trim();
            }
        }
        catch (XmlException)
        {
            // Truncated or malformed events can still be identified by channel and ID.
        }

        return fields;
    }
}
