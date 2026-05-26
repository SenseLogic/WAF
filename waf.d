/*
    This file is part of the Waf distribution.

    https://github.com/SenseLogic/WAF

    Copyright (C) 2026 Eric Pelzer (ecstatic.coder@gmail.com)

    Waf is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, version 3.

    Waf is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Waf.  If not, see <http://www.gnu.org/licenses/>.
*/

// -- IMPORTS

import core.stdc.stdlib : exit;
import core.sys.windows.winnls : CP_ACP, CP_OEMCP;
import std.algorithm : sort;
import std.file : exists, mkdirRecurse, write;
import std.format : format;
import std.process : execute;
import std.stdio : writeln;
import std.string : indexOf, lastIndexOf, replace, split, startsWith, strip, stripRight;
import std.windows.charset : fromMBSz;

// -- TYPES

struct InstalledApplication
{
    string
        Name,
        InstalledVersion,
        Publisher;
}

// ~~

struct WingetPackage
{
    string
        Name,
        Id,
        Version;
    bool
        IsValid;
}

// ~~

struct MatchRecord
{
    string
        InstalledApp,
        InstalledVersion,
        Publisher,
        WingetName,
        WingetId,
        WingetVersion,
        WingetCommand;
}

// -- FUNCTIONS

void PrintError(
    string message
    )
{
    writeln( "*** ERROR : ", message );
}

// ~~

void Abort(
    string message
    )
{
    PrintError( message );

    exit( -1 );
}

// ~~

void Abort(
    string message,
    Exception exception
    )
{
    PrintError( message );
    PrintError( exception.msg );

    exit( -1 );
}

// ~~

string GetFolderPath(
    string file_path
    )
{
    long
        slash_character_index;

    slash_character_index = file_path.lastIndexOf( '/' );

    if ( slash_character_index >= 0 )
    {
        return file_path[ 0 .. slash_character_index + 1 ];
    }
    else
    {
        return "";
    }
}

// ~~

void CreateFolder(
    string folder_path
    )
{
    try
    {
        if ( folder_path != ""
             && folder_path != "/"
             && !folder_path.exists() )
        {
            writeln( "Creating folder : ", folder_path );

            folder_path.mkdirRecurse();
        }
    }
    catch ( Exception exception )
    {
        Abort( "Can't create folder : " ~ folder_path, exception );
    }
}

// ~~

void WriteText(
    string file_path,
    string file_text
    )
{
    CreateFolder( file_path.GetFolderPath() );

    try
    {
        writeln( "Writing file : ", file_path );

        file_path.write( file_text );
    }
    catch ( Exception exception )
    {
        Abort( "Can't write file : " ~ file_path, exception );
    }
}

// ~~

string NormalizeLineEndings(
    string text
    )
{
    return text.replace( "\r\n", "\n" ).replace( "\r", "\n" );
}

// ~~

string DecodeFromCodePage(
    string text,
    int code_page
    )
{
    immutable(char)[]
        null_terminated_text;

    if ( text.length > 0 )
    {
        null_terminated_text = cast( immutable( char )[] )( text ~ '\0' );

        return fromMBSz( null_terminated_text.ptr, code_page );
    }
    else
    {
        return "";
    }
}

// ~~

string GetSafeText(
    string text
    )
{
    long
        index;
    string
        safe_text;

    safe_text = "";
    index = 0;

    while ( index < text.length )
    {
        long
            sequence_length;
        ubyte
            first_byte,
            second_byte;
        bool
            sequence_is_valid;

        first_byte = cast( ubyte )text[ index ];

        if ( first_byte < 0x80 )
        {
            safe_text ~= text[ index ];
            ++index;
            continue;
        }

        if ( first_byte >= 0xC2
             && first_byte <= 0xDF )
        {
            sequence_length = 2;
        }
        else if ( first_byte >= 0xE0
                  && first_byte <= 0xEF )
        {
            sequence_length = 3;
        }
        else if ( first_byte >= 0xF0
                  && first_byte <= 0xF4 )
        {
            sequence_length = 4;
        }
        else
        {
            safe_text ~= '?';
            ++index;
            continue;
        }

        if ( index + sequence_length > text.length )
        {
            safe_text ~= '?';
            break;
        }

        sequence_is_valid = true;
        second_byte = cast( ubyte )text[ index + 1 ];

        foreach ( continuation_index; 1 .. sequence_length )
        {
            ubyte
                continuation_byte;

            continuation_byte = cast( ubyte )text[ index + continuation_index ];

            if ( continuation_byte < 0x80
                 || continuation_byte > 0xBF )
            {
                sequence_is_valid = false;
                break;
            }
        }

        if ( sequence_is_valid
             && sequence_length == 3 )
        {
            if ( ( first_byte == 0xE0
                   && second_byte < 0xA0 )
                 || ( first_byte == 0xED
                      && second_byte >= 0xA0 ) )
            {
                sequence_is_valid = false;
            }
        }
        else if ( sequence_is_valid
                  && sequence_length == 4 )
        {
            if ( ( first_byte == 0xF0
                   && second_byte < 0x90 )
                 || ( first_byte == 0xF4
                      && second_byte > 0x8F ) )
            {
                sequence_is_valid = false;
            }
        }

        if ( sequence_is_valid )
        {
            safe_text ~= text[ index .. index + sequence_length ];
            index += sequence_length;
        }
        else
        {
            safe_text ~= '?';
            ++index;
        }
    }

    return safe_text;
}

// ~~

string GetNormalizedText(
    string text
    )
{
    bool
        has_non_ascii;

    has_non_ascii = false;

    for ( long character_index = 0;
          character_index < text.length;
          ++character_index )
    {
        if ( cast( ubyte )text[ character_index ] >= 0x80 )
        {
            has_non_ascii = true;
            break;
        }
    }

    if ( has_non_ascii )
    {
        foreach ( code_page; [ cast( int )CP_OEMCP, cast( int )CP_ACP ] )
        {
            try
            {
                return text.DecodeFromCodePage( code_page );
            }
            catch ( Exception )
            {
            }
        }

        return text;
    }
    else
    {
        return text;
    }
}

// ~~

bool IsBlank(
    string text
    )
{
    return text.strip().length == 0;
}

// ~~

bool HasText(
    string text
    )
{
    return !text.IsBlank();
}

// ~~

bool IsSeparatorLine(
    string line
    )
{
    foreach ( character; line )
    {
        if ( character != '-' )
        {
            return false;
        }
    }

    return line.length >= 3;
}

// ~~

bool IsSpinnerLine(
    string line
    )
{
    string
        trimmed_line;

    trimmed_line = line.strip();

    return trimmed_line == "-"
           || trimmed_line == "\\"
           || trimmed_line == "|"
           || trimmed_line == "/";
}

// ~~

bool IsRelevantWingetOutputLine(
    string line
    )
{
    return line.HasText()
           && !line.IsSpinnerLine()
           && line.indexOf( "█" ) < 0
           && line.indexOf( "▒" ) < 0;
}

// ~~

bool IsPackageResultLine(
    string line
    )
{
    return !line.IsSeparatorLine()
           && !line.startsWith( "No package found" );
}

// ~~

string RemoveAnsiEscapeSequences(
    string text
    )
{
    bool
        character_is_inside_escape_sequence;
    string
        output_text;

    character_is_inside_escape_sequence = false;
    output_text = "";

    foreach ( character; text )
    {
        if ( character_is_inside_escape_sequence )
        {
            if ( character >= '@'
                 && character <= '~' )
            {
                character_is_inside_escape_sequence = false;
            }
        }
        else if ( character == 27 )
        {
            character_is_inside_escape_sequence = true;
        }
        else
        {
            output_text ~= character;
        }
    }

    return output_text;
}

// ~~

string CollapseSpaces(
    string text
    )
{
    while ( text.indexOf( "  " ) >= 0 )
    {
        text = text.replace( "  ", " " );
    }

    return text.strip();
}

// ~~

string CleanSearchName(
    string application_name
    )
{
    long
        parenthesis_level;
    string
        search_name;

    parenthesis_level = 0;
    search_name = "";

    foreach ( character; application_name )
    {
        if ( character == '(' )
        {
            ++parenthesis_level;

            if ( search_name.length > 0
                 && search_name[ $ - 1 ] != ' ' )
            {
                search_name ~= ' ';
            }
        }
        else if ( parenthesis_level > 0 )
        {
            if ( character == ')' )
            {
                --parenthesis_level;
            }
        }
        else
        {
            search_name ~= character;
        }
    }

    search_name = " " ~ search_name ~ " ";
    search_name = search_name.replace( " x64 ", " " );
    search_name = search_name.replace( " x86 ", " " );
    search_name = search_name.replace( " 64-bit ", " " );
    search_name = search_name.replace( " 32-bit ", " " );

    return search_name.CollapseSpaces();
}

// ~~

string GetRegistryValue(
    string line
    )
{
    long
        registry_type_index,
        value_index;

    registry_type_index = line.indexOf( "REG_" );

    if ( registry_type_index >= 0 )
    {
        value_index = registry_type_index;

        while ( value_index < line.length
                && line[ value_index ] != ' ' )
        {
            ++value_index;
        }

        while ( value_index < line.length
                && line[ value_index ] == ' ' )
        {
            ++value_index;
        }

        if ( value_index < line.length )
        {
            return line[ value_index .. $ ].strip();
        }
        else
        {
            return "";
        }
    }
    else
    {
        return "";
    }
}

// ~~

InstalledApplication[] GetInstalledApplicationArray(
    )
{
    InstalledApplication[string]
        application_map;
    string
        current_display_name,
        current_publisher,
        current_version,
        registry_output,
        trimmed_line;
    string[]
        line_array,
        registry_path_array;
    bool
        current_entry_is_system_component;

    void StoreCurrentEntry(
        )
    {
        InstalledApplication
            application;

        if ( current_display_name == ""
             || current_entry_is_system_component )
        {
            return;
        }

        if ( current_display_name in application_map )
        {
            if ( current_version != ""
                 && application_map[ current_display_name ].InstalledVersion == "" )
            {
                application_map[ current_display_name ].InstalledVersion = current_version;
            }

            if ( current_publisher != ""
                 && application_map[ current_display_name ].Publisher == "" )
            {
                application_map[ current_display_name ].Publisher = current_publisher;
            }
        }
        else
        {
            application.Name = current_display_name;
            application.InstalledVersion = current_version;
            application.Publisher = current_publisher;

            application_map[ current_display_name ] = application;
        }
    }

    registry_path_array = [
        `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
        `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
        `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
        ];

    foreach ( registry_path; registry_path_array )
    {
        auto
            command_result = execute( [ "reg", "query", registry_path, "/s" ] );

        if ( command_result.status == 0 )
        {
            registry_output = command_result.output.GetNormalizedText().NormalizeLineEndings();
            line_array = registry_output.split( '\n' );

            current_display_name = "";
            current_publisher = "";
            current_version = "";
            current_entry_is_system_component = false;

            foreach ( line; line_array )
            {
                trimmed_line = line.stripRight();

                if ( trimmed_line.startsWith( "HKEY_" ) )
                {
                    StoreCurrentEntry();

                    current_display_name = "";
                    current_publisher = "";
                    current_version = "";
                    current_entry_is_system_component = false;
                }
                else if ( trimmed_line.HasText() )
                {
                    trimmed_line = trimmed_line.strip();

                    if ( trimmed_line.startsWith( "DisplayName" ) )
                    {
                        current_display_name = trimmed_line.GetRegistryValue();
                    }
                    else if ( trimmed_line.startsWith( "DisplayVersion" ) )
                    {
                        current_version = trimmed_line.GetRegistryValue();
                    }
                    else if ( trimmed_line.startsWith( "Publisher" ) )
                    {
                        current_publisher = trimmed_line.GetRegistryValue();
                    }
                    else if ( trimmed_line.startsWith( "SystemComponent" ) )
                    {
                        current_entry_is_system_component = trimmed_line.GetRegistryValue() == "0x1";
                    }
                }
            }

            StoreCurrentEntry();
        }
        else
        {
            continue;
        }
    }

    InstalledApplication[]
        application_array;

    foreach ( application; application_map )
    {
        application_array ~= application;
    }

    application_array.sort!(
        ( application_a, application_b ) => application_a.Name < application_b.Name
        );

    return application_array;
}

// ~~

WingetPackage[] ConvertWingetOutputToPackageArray(
    string winget_output
    )
{
    long
        column_index,
        end_index,
        header_index,
        line_index,
        start_index;
    string
        clean_line,
        header_line,
        line;
    string[string]
        value_by_column_name_map;
    string[]
        clean_line_array,
        column_name_array,
        line_array;
    long[]
        column_start_array;
    WingetPackage
        winget_package;
    WingetPackage[]
        package_array;

    line_array = winget_output.NormalizeLineEndings().split( '\n' );

    foreach ( raw_line; line_array )
    {
        clean_line = raw_line.RemoveAnsiEscapeSequences().stripRight();

        if ( clean_line.IsRelevantWingetOutputLine() )
        {
            clean_line_array ~= clean_line;
        }
        else
        {
            continue;
        }
    }

    header_index = -1;

    for ( line_index = 0;
          line_index + 1 < clean_line_array.length;
          ++line_index )
    {
        if ( clean_line_array[ line_index + 1 ].IsSeparatorLine() )
        {
            header_index = line_index;
            break;
        }
    }

    if ( header_index >= 0 )
    {
        header_line = clean_line_array[ header_index ];
        start_index = 0;

        while ( start_index < header_line.length )
        {
            while ( start_index < header_line.length
                    && header_line[ start_index ] == ' ' )
            {
                ++start_index;
            }

            if ( start_index < header_line.length )
            {
                end_index = start_index;

                while ( end_index < header_line.length
                        && header_line[ end_index ] != ' ' )
                {
                    ++end_index;
                }

                column_name_array ~= header_line[ start_index .. end_index ];
                column_start_array ~= cast( long )start_index;
                start_index = end_index;
            }
            else
            {
                break;
            }
        }

        for ( line_index = header_index + 2;
              line_index < clean_line_array.length;
              ++line_index )
        {
            line = clean_line_array[ line_index ];

            if ( line.IsPackageResultLine() )
            {
                value_by_column_name_map = null;

                for ( column_index = 0;
                      column_index < column_name_array.length;
                      ++column_index )
                {
                    start_index = cast( long )column_start_array[ column_index ];

                    if ( column_index + 1 < column_start_array.length )
                    {
                        end_index = cast( long )column_start_array[ column_index + 1 ];
                    }
                    else
                    {
                        end_index = line.length;
                    }

                    if ( start_index < line.length )
                    {
                        if ( end_index > line.length )
                        {
                            end_index = line.length;
                        }

                        value_by_column_name_map[ column_name_array[ column_index ] ]
                            = line[ start_index .. end_index ].strip();
                    }
                    else
                    {
                        value_by_column_name_map[ column_name_array[ column_index ] ] = "";
                    }
                }

                if ( value_by_column_name_map.length > 0 )
                {
                    winget_package.Name = "Name" in value_by_column_name_map
                                          ? value_by_column_name_map[ "Name" ]
                                          : "";
                    winget_package.Id = "Id" in value_by_column_name_map
                                        ? value_by_column_name_map[ "Id" ]
                                        : "";
                    winget_package.Version = "Version" in value_by_column_name_map
                                             ? value_by_column_name_map[ "Version" ]
                                             : "";
                    winget_package.IsValid = winget_package.Name != ""
                                             || winget_package.Id != ""
                                             || winget_package.Version != "";

                    if ( winget_package.IsValid )
                    {
                        package_array ~= winget_package;
                    }
                }
            }
            else
            {
                continue;
            }
        }
    }
    else
    {
        return package_array;
    }

    return package_array;
}

// ~~

WingetPackage GetWingetPackage(
    string search_name
    )
{
    string[][]
        command_argument_array_array;

    command_argument_array_array = [
        [
            "winget",
            "search",
            "--name", search_name,
            "--exact",
            "--source", "winget",
            "--count", "1",
            "--accept-source-agreements",
            "--disable-interactivity"
            ],
        [
            "winget",
            "search",
            "--name", search_name,
            "--source", "winget",
            "--count", "1",
            "--accept-source-agreements",
            "--disable-interactivity"
            ]
        ];

    foreach ( command_argument_array; command_argument_array_array )
    {
        auto
            command_result = execute( command_argument_array );
        WingetPackage[]
            package_array;

        if ( command_result.status == 0 )
        {
            package_array = command_result.output.GetNormalizedText().ConvertWingetOutputToPackageArray();

            if ( package_array.length > 0 )
            {
                return package_array[ 0 ];
            }
        }
        else
        {
            continue;
        }
    }

    return WingetPackage.init;
}

// ~~

string GetWingetCommand(
    string winget_id
    )
{
    if ( winget_id != "" )
    {
        return "winget install --id " ~ winget_id;
    }
    else
    {
        return "";
    }
}

// ~~

MatchRecord[] GetMatchRecordArray(
    InstalledApplication[] application_array
    )
{
    long
        application_index;
    string
        search_name;
    MatchRecord[]
        record_array;
    WingetPackage
        winget_package;

    for ( application_index = 0;
          application_index < application_array.length;
          ++application_index )
    {
        writeln(
            "Searching winget package ",
            application_index + 1,
            " / ",
            application_array.length,
            " : ",
            application_array[ application_index ].Name
            );

        search_name = application_array[ application_index ].Name.CleanSearchName();
        winget_package = WingetPackage.init;

        if ( search_name.length >= 3 )
        {
            winget_package = search_name.GetWingetPackage();
        }

        record_array ~= MatchRecord(
            application_array[ application_index ].Name,
            application_array[ application_index ].InstalledVersion,
            application_array[ application_index ].Publisher,
            winget_package.Name,
            winget_package.Id,
            winget_package.Version,
            winget_package.Id.GetWingetCommand()
            );
    }

    record_array.sort!(
        ( record_a, record_b ) => record_a.InstalledApp < record_b.InstalledApp
        );

    return record_array;
}

// ~~

long GetMaximumLength(
    long current_length,
    string text
    )
{
    if ( text.length > current_length )
    {
        return text.length;
    }

    return current_length;
}

// ~~

string RepeatCharacter(
    char character,
    long count
    )
{
    long
        character_index;
    string
        text;

    text = "";

    for ( character_index = 0;
          character_index < count;
          ++character_index )
    {
        text ~= character;
    }

    return text;
}

// ~~

char GetHexadecimalCharacter(
    uint value
    )
{
    if ( value < 10 )
    {
        return cast( char )( '0' + value );
    }

    return cast( char )( 'A' + value - 10 );
}

// ~~

string GetEscapedCsvText(
    string text
    )
{
    return "\"" ~ text.replace( "\"", "\"\"" ) ~ "\"";
}

// ~~

string GetEscapedJsonText(
    string text
    )
{
    string
        output_text;

    output_text = "";

    foreach ( character; text )
    {
        switch ( character )
        {
            case '\\' :
            {
                output_text ~= "\\\\";
                break;
            }

            case '"' :
            {
                output_text ~= "\\\"";
                break;
            }

            case '\n' :
            {
                output_text ~= "\\n";
                break;
            }

            case '\r' :
            {
                output_text ~= "\\r";
                break;
            }

            case '\t' :
            {
                output_text ~= "\\t";
                break;
            }

            default :
            {
                if ( character < 32 )
                {
                    output_text
                        ~= "\\u00"
                           ~ GetHexadecimalCharacter( cast( uint )character / 16 )
                           ~ GetHexadecimalCharacter( cast( uint )character % 16 );
                }
                else
                {
                    output_text ~= character;
                }
            }
        }
    }

    return output_text;
}

// ~~

void WriteCsvFile(
    string file_path,
    MatchRecord[] record_array
    )
{
    string
        file_text;

    file_text
        = "\"InstalledApp\",\"InstalledVersion\",\"Publisher\",\"WingetName\",\"WingetId\",\"WingetVersion\",\"WingetCommand\"\n";

    foreach ( record; record_array )
    {
        file_text
            ~= record.InstalledApp.GetEscapedCsvText()
               ~ ","
               ~ record.InstalledVersion.GetEscapedCsvText()
               ~ ","
               ~ record.Publisher.GetEscapedCsvText()
               ~ ","
               ~ record.WingetName.GetEscapedCsvText()
               ~ ","
               ~ record.WingetId.GetEscapedCsvText()
               ~ ","
               ~ record.WingetVersion.GetEscapedCsvText()
               ~ ","
               ~ record.WingetCommand.GetEscapedCsvText()
               ~ "\n";
    }

    file_path.WriteText( file_text );
}

// ~~

void WriteJsonFile(
    string file_path,
    MatchRecord[] record_array
    )
{
    string
        file_text;

    file_text = "[\n";

    foreach ( record_index, record; record_array )
    {
        if ( record_index > 0 )
        {
            file_text ~= ",\n";
        }

        file_text
            ~= "    {\n"
               ~ "        \"InstalledApp\": \"" ~ record.InstalledApp.GetEscapedJsonText() ~ "\",\n"
               ~ "        \"InstalledVersion\": \"" ~ record.InstalledVersion.GetEscapedJsonText() ~ "\",\n"
               ~ "        \"Publisher\": \"" ~ record.Publisher.GetEscapedJsonText() ~ "\",\n"
               ~ "        \"WingetName\": \"" ~ record.WingetName.GetEscapedJsonText() ~ "\",\n"
               ~ "        \"WingetId\": \"" ~ record.WingetId.GetEscapedJsonText() ~ "\",\n"
               ~ "        \"WingetVersion\": \"" ~ record.WingetVersion.GetEscapedJsonText() ~ "\",\n"
               ~ "        \"WingetCommand\": \"" ~ record.WingetCommand.GetEscapedJsonText() ~ "\"\n"
               ~ "    }";
    }

    file_text ~= "\n]\n";

    file_path.WriteText( file_text );
}

// ~~

void WriteConsoleReport(
    MatchRecord[] record_array
    )
{
    long
        installed_app_width,
        installed_version_width,
        publisher_width,
        winget_command_width,
        winget_id_width,
        winget_name_width,
        winget_version_width;

    installed_app_width = "InstalledApp".length;
    installed_version_width = "InstalledVersion".length;
    publisher_width = "Publisher".length;
    winget_name_width = "WingetName".length;
    winget_id_width = "WingetId".length;
    winget_version_width = "WingetVersion".length;
    winget_command_width = "WingetCommand".length;

    foreach ( record; record_array )
    {
        installed_app_width = installed_app_width.GetMaximumLength( record.InstalledApp );
        installed_version_width = installed_version_width.GetMaximumLength( record.InstalledVersion );
        publisher_width = publisher_width.GetMaximumLength( record.Publisher );
        winget_name_width = winget_name_width.GetMaximumLength( record.WingetName );
        winget_id_width = winget_id_width.GetMaximumLength( record.WingetId );
        winget_version_width = winget_version_width.GetMaximumLength( record.WingetVersion );
        winget_command_width = winget_command_width.GetMaximumLength( record.WingetCommand );
    }

    writeln( "" );
    writeln( "Applications with possible winget matches :" );
    writeln( "" );
    writeln(
        format( "%-*s", cast( int )installed_app_width, "InstalledApp" ),
        "  ",
        format( "%-*s", cast( int )installed_version_width, "InstalledVersion" ),
        "  ",
        format( "%-*s", cast( int )publisher_width, "Publisher" ),
        "  ",
        format( "%-*s", cast( int )winget_name_width, "WingetName" ),
        "  ",
        format( "%-*s", cast( int )winget_id_width, "WingetId" ),
        "  ",
        format( "%-*s", cast( int )winget_version_width, "WingetVersion" ),
        "  ",
        format( "%-*s", cast( int )winget_command_width, "WingetCommand" )
        );
    writeln(
        RepeatCharacter( '-', installed_app_width ),
        "  ",
        RepeatCharacter( '-', installed_version_width ),
        "  ",
        RepeatCharacter( '-', publisher_width ),
        "  ",
        RepeatCharacter( '-', winget_name_width ),
        "  ",
        RepeatCharacter( '-', winget_id_width ),
        "  ",
        RepeatCharacter( '-', winget_version_width ),
        "  ",
        RepeatCharacter( '-', winget_command_width )
        );

    foreach ( record; record_array )
    {
        writeln(
            format( "%-*s", cast( int )installed_app_width, record.InstalledApp ),
            "  ",
            format( "%-*s", cast( int )installed_version_width, record.InstalledVersion ),
            "  ",
            format( "%-*s", cast( int )publisher_width, record.Publisher ),
            "  ",
            format( "%-*s", cast( int )winget_name_width, record.WingetName ),
            "  ",
            format( "%-*s", cast( int )winget_id_width, record.WingetId ),
            "  ",
            format( "%-*s", cast( int )winget_version_width, record.WingetVersion ),
            "  ",
            format( "%-*s", cast( int )winget_command_width, record.WingetCommand )
            );
    }
}

// ~~

void main(
    string[] argument_array
    )
{
    InstalledApplication[]
        application_array;
    MatchRecord[]
        record_array;
    string
        output_folder_path;

    argument_array = argument_array[ 1 .. $ ];

    if ( argument_array.length == 1 )
    {
        output_folder_path = argument_array[ 0 ];

        if ( output_folder_path.length > 0
             && output_folder_path[ $ - 1 ] == '/' )
        {
            writeln( "Collecting installed applications..." );

            application_array = GetInstalledApplicationArray();

            writeln( "Installed applications found : ", application_array.length );
            writeln( "Searching winget packages..." );

            record_array = application_array.GetMatchRecordArray();

            record_array.WriteConsoleReport();
            WriteCsvFile( output_folder_path ~ "waf.csv", record_array );
            WriteJsonFile( output_folder_path ~ "waf.json", record_array );
        }
        else
        {
            PrintError( "The output_folder_path argument must end with '/'." );
            exit( -1 );
        }
    }
    else
    {
        PrintError( "Usage : waf OUTPUT_FOLDER_PATH/" );
        exit( -1 );
    }
}
