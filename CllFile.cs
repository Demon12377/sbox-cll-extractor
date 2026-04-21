using System.Text.Json;
using Mono.Cecil;
using System.Text;

namespace SboxCllExtractor;

public class CllFile
{
    public CllFile() { }

    public string PackageIdent { get; set; } = string.Empty;
    public string CompilerSettings { get; set; } = string.Empty;
    public string ProjectReferences { get; set; } = string.Empty;
    public List<TextBlock> TextBlocks { get; set; } = new();
    public List<TextFile> TextFiles { get; set; } = new();
    public List<TextFile> Resources { get; set; } = new();

    private const long MAGIC_OFFSET = 0x4;
    // 0x47, 0x4D, 0x43, 0x41: "GMCA"
    private const int MAGIC_VALUE = 1094929735;
    private const long PACKAGE_NAME_OFFSET = 0x10;

    public static bool IsCllFile( in byte[] bytes )
    {
        using MemoryStream reader = new MemoryStream(bytes, false)
            ?? throw new InvalidOperationException("Unable to create MemoryStream from input bytes.");

        if ( reader.Length < MAGIC_OFFSET + sizeof(int) )
            return false;

        reader.Seek(MAGIC_OFFSET, SeekOrigin.Begin);
        // Read the magic value
        if (!reader.TryReadInt32(out int magic))
            return false;

        return magic == MAGIC_VALUE;
    }

    public static CllFile Parse( in byte[] bytes, Action<string>? log = null )
    {
        using MemoryStream reader = new MemoryStream( bytes, false ) 
            ?? throw new InvalidOperationException("Unable to create MemoryStream from input bytes.");

        if ( !IsCllFile( bytes ) )
            throw new FormatException("Invalid magic, will not attempt to parse CLL.");

        log?.Invoke( $"Parsing CLL file" );

        // 0x08 seems to always be 1005
        // 0x0C is unknown

        reader.Seek(PACKAGE_NAME_OFFSET, SeekOrigin.Begin);
        if ( !reader.TryReadLengthPrependedAsciiString(out string packageIdent) )
            throw new FormatException("Unable to read package name.");
        log?.Invoke($"Package ident: {packageIdent}");

        if ( !reader.TryReadLengthPrependedAsciiString( out string compilerSettings ) )
            throw new FormatException("Unable to read compiler settings.");
        log?.Invoke($"Compiler settings: {compilerSettings}");

        if ( !reader.TryReadLengthPrependedAsciiString( out string projectReferences ) )
            throw new FormatException("Unable to read project references.");
        log?.Invoke($"Project references: {projectReferences}");

        if ( !reader.TryReadLengthPrependedAsciiString( out string csTextString ) )
            throw new FormatException("Unable to read C# text block.");
        csTextString = WrapTextFileArray(csTextString);
        log?.Invoke($"Read C# text block, length: {csTextString.Length}");
        
        var csTextBlock = JsonSerializer.Deserialize<TextBlock>( csTextString )
            ?? throw new FormatException($"Unable to deserialize C# text block: {csTextString}");

        log?.Invoke($"Read {csTextBlock.TextFiles.Count} C# text file(s).");

        if ( !reader.TryReadLengthPrependedAsciiString( out string razorTextString ) )
            throw new FormatException("Unable to read Razor text block.");
        razorTextString = WrapTextFileArray( razorTextString );
        log?.Invoke($"Read Razor text block, length: {razorTextString.Length}");

        var razorTextBlock = JsonSerializer.Deserialize<TextBlock>( razorTextString )
            ?? throw new FormatException($"Unable to deserialize Razor text block: {razorTextString}");

        log?.Invoke($"Read {razorTextBlock.TextFiles.Count} Razor text file(s).");

        var textBlocks = new List<TextBlock>() { csTextBlock, razorTextBlock };

        // There's another text block at the end, but it's just mappings between file paths.

        var resources = new List<TextFile>();
        try
        {
            resources = ExtractEmbeddedResources(bytes, packageIdent, log);
        }
        catch (Exception ex)
        {
            log?.Invoke($"Failed to extract embedded resources: {ex.Message}");
        }

        return new CllFile()
        {
            PackageIdent = packageIdent,
            CompilerSettings = compilerSettings,
            ProjectReferences = projectReferences,
            TextBlocks = textBlocks,
            Resources = resources
        };

        static string WrapTextFileArray(string stringTextBlock) => $"{{ \"TextFiles\": {stringTextBlock}}}";
    }

    private static List<TextFile> ExtractEmbeddedResources(byte[] bytes, string packageIdent, Action<string>? log)
    {
        var resources = new List<TextFile>();
        int mzOffset = FindMZSignature(bytes);
        if (mzOffset == -1)
        {
            log?.Invoke("No embedded assembly (MZ signature) found in CLL file.");
            return resources;
        }

        log?.Invoke($"Embedded assembly found at offset: 0x{mzOffset:X}");

        using var ms = new MemoryStream(bytes, mzOffset, bytes.Length - mzOffset);
        var assembly = AssemblyDefinition.ReadAssembly(ms);
        log?.Invoke($"Loaded assembly: {assembly.FullName}");

        foreach (var resource in assembly.MainModule.Resources)
        {
            if (resource is EmbeddedResource embeddedResource)
            {
                string name = embeddedResource.Name;
                log?.Invoke($"Extracting resource: {name}");
                using var resourceStream = embeddedResource.GetResourceStream();

                // Some resources might be binary. The TextFile class currently only has a string Text property.
                // For now, we continue treating them as UTF-8 text as requested for the web stack files.
                using var reader = new StreamReader(resourceStream, Encoding.UTF8);
                string text = reader.ReadToEnd();

                resources.Add(new TextFile
                {
                    Text = text,
                    LocalPath = ReconstructPath(name, packageIdent)
                });
            }
        }

        return resources;
    }

    private static int FindMZSignature(byte[] bytes)
    {
        for (int i = 0; i < bytes.Length - 1; i++)
        {
            if (bytes[i] == 0x4D && bytes[i + 1] == 0x5A) // 'M', 'Z'
            {
                return i;
            }
        }
        return -1;
    }

    private static string ReconstructPath(string resourceName, string packageIdent)
    {
        string path = resourceName;

        // Try to remove package ident prefix
        if (!string.IsNullOrEmpty(packageIdent) && path.StartsWith(packageIdent + ".", StringComparison.OrdinalIgnoreCase))
        {
            path = path.Substring(packageIdent.Length + 1);
        }

        // We want to replace dots with slashes, but not in the extension.
        // Extensions can be compound like .razor.scss.

        var extensions = new[] { ".razor.scss", ".scss", ".css", ".json", ".html", ".xml", ".scene" };
        string foundExtension = "";
        foreach (var ext in extensions.OrderByDescending(e => e.Length))
        {
            if (path.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
            {
                foundExtension = path.Substring(path.Length - ext.Length);
                path = path.Substring(0, path.Length - ext.Length);
                break;
            }
        }

        // If no known extension found, just take the last part after the last dot
        if (string.IsNullOrEmpty(foundExtension))
        {
            int lastDot = path.LastIndexOf('.');
            if (lastDot != -1)
            {
                foundExtension = path.Substring(lastDot);
                path = path.Substring(0, lastDot);
            }
        }

        path = path.Replace('.', '/');
        return path + foundExtension;
    }
}
