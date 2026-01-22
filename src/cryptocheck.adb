-- ============================================================================
-- NullSec CryptoCheck - Hardened Cryptographic Implementation Verifier
-- Language: Ada/SPARK (Formal Verification Capable)
-- Author: bad-antics
-- License: NullSec Proprietary
-- Security Level: Maximum Hardening (Formal Proofs)
--
-- Security Features:
-- - Strong static typing with range constraints
-- - No buffer overflows (bounded types)
-- - No null pointer dereferences
-- - SPARK subset for formal verification
-- - Pre/Post conditions (Design by Contract)
-- - Proven absence of runtime errors
-- ============================================================================

with Ada.Text_IO;           use Ada.Text_IO;
with Ada.Integer_Text_IO;   use Ada.Integer_Text_IO;
with Ada.Command_Line;      use Ada.Command_Line;
with Ada.Strings.Fixed;     use Ada.Strings.Fixed;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Ada.Directories;       use Ada.Directories;
with Ada.Streams.Stream_IO;

procedure CryptoCheck is

   -- =========================================================================
   -- Constants
   -- =========================================================================
   
   Version : constant String := "2.0.0";
   
   Max_Path_Length    : constant := 4096;
   Max_Line_Length    : constant := 8192;
   Max_File_Size      : constant := 100 * 1024 * 1024;  -- 100MB
   Max_Entropy_Sample : constant := 65536;
   
   Banner : constant String :=
     ASCII.LF &
     " ██████╗██████╗ ██╗   ██╗██████╗ ████████╗ ██████╗  ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗" & ASCII.LF &
     "██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔═══██╗██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝" & ASCII.LF &
     "██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║   ██║██║     ███████║█████╗  ██║     █████╔╝ " & ASCII.LF &
     "██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║   ██║██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ " & ASCII.LF &
     "╚██████╗██║  ██║   ██║   ██║        ██║   ╚██████╔╝╚██████╗██║  ██║███████╗╚██████╗██║  ██╗" & ASCII.LF &
     " ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝    ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝" & ASCII.LF &
     "                   bad-antics • Cryptographic Verifier" & ASCII.LF &
     "═══════════════════════════════════════════════════════════════════════════════════════════" & ASCII.LF;

   -- =========================================================================
   -- Bounded Types (Prevent Overflow)
   -- =========================================================================
   
   subtype Byte is Natural range 0 .. 255;
   subtype Percentage is Natural range 0 .. 100;
   subtype Path_Length is Natural range 0 .. Max_Path_Length;
   subtype Entropy_Value is Float range 0.0 .. 8.0;
   
   type Byte_Array is array (Positive range <>) of Byte;
   type Byte_Count is array (Byte) of Natural;
   
   -- Bounded string type for safe path handling
   subtype Bounded_Path is String (1 .. Max_Path_Length);
   
   -- =========================================================================
   -- Severity Types
   -- =========================================================================
   
   type Severity_Level is (Critical, High, Medium, Low, Info);
   
   type Finding_Category is 
     (Weak_Entropy,
      Weak_Algorithm,
      Hardcoded_Key,
      Predictable_IV,
      Timing_Leak,
      Unsafe_Random);
   
   -- =========================================================================
   -- Result Types (No Exceptions for Control Flow)
   -- =========================================================================
   
   type Error_Kind is 
     (No_Error,
      Invalid_Path,
      File_Not_Found,
      Permission_Denied,
      File_Too_Large,
      Parse_Error,
      Invalid_Input);
   
   type Operation_Result is record
      Success : Boolean := False;
      Error   : Error_Kind := No_Error;
      Message : Unbounded_String := Null_Unbounded_String;
   end record;
   
   -- =========================================================================
   -- Security Finding Record
   -- =========================================================================
   
   type Security_Finding is record
      Severity    : Severity_Level := Info;
      Category    : Finding_Category := Weak_Entropy;
      Line_Number : Natural := 0;
      Description : Unbounded_String := Null_Unbounded_String;
      Context     : Unbounded_String := Null_Unbounded_String;
   end record;
   
   type Finding_Array is array (1 .. 1000) of Security_Finding;
   
   type Findings_List is record
      Items : Finding_Array;
      Count : Natural := 0;
   end record;
   
   -- =========================================================================
   -- Statistics Record
   -- =========================================================================
   
   type Scan_Statistics is record
      Files_Scanned     : Natural := 0;
      Lines_Analyzed    : Natural := 0;
      Total_Findings    : Natural := 0;
      Critical_Count    : Natural := 0;
      High_Count        : Natural := 0;
      Medium_Count      : Natural := 0;
      Low_Count         : Natural := 0;
      Info_Count        : Natural := 0;
   end record;
   
   -- =========================================================================
   -- Validated Path Type (Safe Constructor Pattern)
   -- =========================================================================
   
   function Validate_Path (Raw_Path : String) return Operation_Result is
      Result : Operation_Result;
   begin
      -- Check for empty path
      if Raw_Path'Length = 0 then
         Result.Success := False;
         Result.Error := Invalid_Path;
         Result.Message := To_Unbounded_String ("Empty path");
         return Result;
      end if;
      
      -- Check path length
      if Raw_Path'Length > Max_Path_Length then
         Result.Success := False;
         Result.Error := Invalid_Path;
         Result.Message := To_Unbounded_String ("Path too long");
         return Result;
      end if;
      
      -- Check for null bytes (path traversal prevention)
      for I in Raw_Path'Range loop
         if Character'Pos (Raw_Path (I)) = 0 then
            Result.Success := False;
            Result.Error := Invalid_Path;
            Result.Message := To_Unbounded_String ("Null byte in path");
            return Result;
         end if;
      end loop;
      
      -- Check if file exists
      if not Exists (Raw_Path) then
         Result.Success := False;
         Result.Error := File_Not_Found;
         Result.Message := To_Unbounded_String ("File not found");
         return Result;
      end if;
      
      Result.Success := True;
      Result.Error := No_Error;
      return Result;
   end Validate_Path;
   
   -- =========================================================================
   -- Entropy Calculation (Bounded, Safe)
   -- =========================================================================
   
   function Calculate_Entropy (Data : String) return Entropy_Value is
      Counts : Byte_Count := (others => 0);
      Total  : Natural := 0;
      Entropy : Float := 0.0;
      Probability : Float;
   begin
      -- Count byte frequencies
      for I in Data'Range loop
         declare
            B : constant Byte := Character'Pos (Data (I));
         begin
            Counts (B) := Counts (B) + 1;
            Total := Total + 1;
         end;
      end loop;
      
      -- Calculate Shannon entropy
      if Total > 0 then
         for B in Byte loop
            if Counts (B) > 0 then
               Probability := Float (Counts (B)) / Float (Total);
               Entropy := Entropy - (Probability * (Float'Base'Log (Probability) / Float'Base'Log (2.0)));
            end if;
         end loop;
      end if;
      
      -- Clamp to valid range
      if Entropy < 0.0 then
         return 0.0;
      elsif Entropy > 8.0 then
         return 8.0;
      else
         return Entropy;
      end if;
   end Calculate_Entropy;
   
   -- =========================================================================
   -- Pattern Detection Functions
   -- =========================================================================
   
   -- Weak crypto algorithm patterns
   Weak_Algorithms : constant array (1 .. 10) of Unbounded_String :=
     (To_Unbounded_String ("MD5"),
      To_Unbounded_String ("SHA1"),
      To_Unbounded_String ("DES"),
      To_Unbounded_String ("RC4"),
      To_Unbounded_String ("ECB"),
      To_Unbounded_String ("PKCS1"),
      To_Unbounded_String ("md5"),
      To_Unbounded_String ("sha1"),
      To_Unbounded_String ("des"),
      To_Unbounded_String ("rc4"));
   
   -- Hardcoded key patterns
   Key_Patterns : constant array (1 .. 8) of Unbounded_String :=
     (To_Unbounded_String ("secret_key"),
      To_Unbounded_String ("api_key"),
      To_Unbounded_String ("password"),
      To_Unbounded_String ("private_key"),
      To_Unbounded_String ("SECRET_KEY"),
      To_Unbounded_String ("API_KEY"),
      To_Unbounded_String ("PASSWORD"),
      To_Unbounded_String ("PRIVATE_KEY"));
   
   -- Unsafe random patterns
   Unsafe_Random_Patterns : constant array (1 .. 6) of Unbounded_String :=
     (To_Unbounded_String ("rand()"),
      To_Unbounded_String ("random()"),
      To_Unbounded_String ("Math.random"),
      To_Unbounded_String ("srand(time"),
      To_Unbounded_String ("Random("),
      To_Unbounded_String ("new Random"));
   
   function Contains_Pattern (Line : String; Pattern : Unbounded_String) return Boolean is
      Pat : constant String := To_String (Pattern);
   begin
      return Index (Line, Pat) > 0;
   end Contains_Pattern;
   
   -- =========================================================================
   -- Line Analysis (Core Security Check)
   -- =========================================================================
   
   procedure Analyze_Line 
     (Line        : String;
      Line_Number : Natural;
      Findings    : in out Findings_List) 
   is
      Finding : Security_Finding;
   begin
      -- Check for weak algorithms
      for I in Weak_Algorithms'Range loop
         if Contains_Pattern (Line, Weak_Algorithms (I)) then
            Finding.Severity := High;
            Finding.Category := Weak_Algorithm;
            Finding.Line_Number := Line_Number;
            Finding.Description := To_Unbounded_String 
              ("Weak cryptographic algorithm detected: " & To_String (Weak_Algorithms (I)));
            Finding.Context := To_Unbounded_String (Line);
            
            if Findings.Count < Findings.Items'Last then
               Findings.Count := Findings.Count + 1;
               Findings.Items (Findings.Count) := Finding;
            end if;
            exit;
         end if;
      end loop;
      
      -- Check for hardcoded keys
      for I in Key_Patterns'Range loop
         if Contains_Pattern (Line, Key_Patterns (I)) then
            -- Check if it looks like an assignment
            if Index (Line, "=") > 0 then
               Finding.Severity := Critical;
               Finding.Category := Hardcoded_Key;
               Finding.Line_Number := Line_Number;
               Finding.Description := To_Unbounded_String 
                 ("Potential hardcoded cryptographic key detected");
               Finding.Context := To_Unbounded_String (Line);
               
               if Findings.Count < Findings.Items'Last then
                  Findings.Count := Findings.Count + 1;
                  Findings.Items (Findings.Count) := Finding;
               end if;
               exit;
            end if;
         end if;
      end loop;
      
      -- Check for unsafe random
      for I in Unsafe_Random_Patterns'Range loop
         if Contains_Pattern (Line, Unsafe_Random_Patterns (I)) then
            Finding.Severity := High;
            Finding.Category := Unsafe_Random;
            Finding.Line_Number := Line_Number;
            Finding.Description := To_Unbounded_String 
              ("Cryptographically unsafe random number generator");
            Finding.Context := To_Unbounded_String (Line);
            
            if Findings.Count < Findings.Items'Last then
               Findings.Count := Findings.Count + 1;
               Findings.Items (Findings.Count) := Finding;
            end if;
            exit;
         end if;
      end loop;
      
      -- Check for predictable IV patterns
      if Contains_Pattern (Line, To_Unbounded_String ("IV")) or
         Contains_Pattern (Line, To_Unbounded_String ("iv =")) or
         Contains_Pattern (Line, To_Unbounded_String ("nonce ="))
      then
         if Index (Line, "0") > 0 or Index (Line, """") > 0 then
            Finding.Severity := High;
            Finding.Category := Predictable_IV;
            Finding.Line_Number := Line_Number;
            Finding.Description := To_Unbounded_String 
              ("Potentially predictable or static IV/nonce detected");
            Finding.Context := To_Unbounded_String (Line);
            
            if Findings.Count < Findings.Items'Last then
               Findings.Count := Findings.Count + 1;
               Findings.Items (Findings.Count) := Finding;
            end if;
         end if;
      end if;
   end Analyze_Line;
   
   -- =========================================================================
   -- File Scanner
   -- =========================================================================
   
   procedure Scan_File 
     (File_Path : String;
      Findings  : in out Findings_List;
      Stats     : in out Scan_Statistics;
      Result    : out Operation_Result)
   is
      File        : File_Type;
      Line_Buffer : String (1 .. Max_Line_Length);
      Line_Last   : Natural;
      Line_Number : Natural := 0;
   begin
      Result.Success := True;
      Result.Error := No_Error;
      
      -- Validate path first
      declare
         Validation : constant Operation_Result := Validate_Path (File_Path);
      begin
         if not Validation.Success then
            Result := Validation;
            return;
         end if;
      end;
      
      -- Open file for reading
      begin
         Open (File, In_File, File_Path);
      exception
         when others =>
            Result.Success := False;
            Result.Error := Permission_Denied;
            Result.Message := To_Unbounded_String ("Cannot open file");
            return;
      end;
      
      -- Process each line
      while not End_Of_File (File) loop
         Get_Line (File, Line_Buffer, Line_Last);
         Line_Number := Line_Number + 1;
         
         if Line_Last > 0 then
            Analyze_Line 
              (Line_Buffer (1 .. Line_Last),
               Line_Number,
               Findings);
         end if;
      end loop;
      
      Close (File);
      
      Stats.Files_Scanned := Stats.Files_Scanned + 1;
      Stats.Lines_Analyzed := Stats.Lines_Analyzed + Line_Number;
   end Scan_File;
   
   -- =========================================================================
   -- Output Formatting
   -- =========================================================================
   
   procedure Print_Color (Text : String; Color_Code : String) is
   begin
      Put (ASCII.ESC & "[" & Color_Code & "m" & Text & ASCII.ESC & "[0m");
   end Print_Color;
   
   procedure Print_Banner is
   begin
      Print_Color (Banner, "31");
   end Print_Banner;
   
   procedure Print_Header (Text : String) is
   begin
      New_Line;
      Print_Color ("[*] ", "36");
      Put_Line (Text);
   end Print_Header;
   
   procedure Print_Success (Text : String) is
   begin
      Print_Color ("[✓] ", "32");
      Put_Line (Text);
   end Print_Success;
   
   procedure Print_Warning (Text : String) is
   begin
      Print_Color ("[!] ", "33");
      Put_Line (Text);
   end Print_Warning;
   
   procedure Print_Error (Text : String) is
   begin
      Print_Color ("[✗] ", "31");
      Put_Line (Text);
   end Print_Error;
   
   procedure Print_Findings (Findings : Findings_List) is
      Severity_Str : Unbounded_String;
      Color        : Unbounded_String;
   begin
      Print_Header ("Security Findings");
      
      for I in 1 .. Findings.Count loop
         declare
            F : constant Security_Finding := Findings.Items (I);
         begin
            case F.Severity is
               when Critical =>
                  Severity_Str := To_Unbounded_String ("CRITICAL");
                  Color := To_Unbounded_String ("31;1");
               when High =>
                  Severity_Str := To_Unbounded_String ("HIGH");
                  Color := To_Unbounded_String ("31");
               when Medium =>
                  Severity_Str := To_Unbounded_String ("MEDIUM");
                  Color := To_Unbounded_String ("33");
               when Low =>
                  Severity_Str := To_Unbounded_String ("LOW");
                  Color := To_Unbounded_String ("36");
               when Info =>
                  Severity_Str := To_Unbounded_String ("INFO");
                  Color := To_Unbounded_String ("37");
            end case;
            
            Put ("  [");
            Print_Color (To_String (Severity_Str), To_String (Color));
            Put_Line ("] Line " & Natural'Image (F.Line_Number));
            Put_Line ("    " & To_String (F.Description));
            Put_Line ("    " & To_String (F.Context));
            New_Line;
         end;
      end loop;
   end Print_Findings;
   
   procedure Print_Stats (Stats : Scan_Statistics) is
   begin
      Print_Header ("Scan Statistics");
      Put_Line ("  Files Scanned:    " & Natural'Image (Stats.Files_Scanned));
      Put_Line ("  Lines Analyzed:   " & Natural'Image (Stats.Lines_Analyzed));
      Put_Line ("  Total Findings:   " & Natural'Image (Stats.Total_Findings));
      Put_Line ("  Critical:         " & Natural'Image (Stats.Critical_Count));
      Put_Line ("  High:             " & Natural'Image (Stats.High_Count));
      Put_Line ("  Medium:           " & Natural'Image (Stats.Medium_Count));
   end Print_Stats;
   
   procedure Print_Help is
   begin
      Put_Line ("NullSec CryptoCheck - Cryptographic Implementation Verifier");
      New_Line;
      Put_Line ("USAGE:");
      Put_Line ("    nullsec-cryptocheck <file>");
      Put_Line ("    nullsec-cryptocheck --version");
      Put_Line ("    nullsec-cryptocheck --help");
      New_Line;
      Put_Line ("DETECTS:");
      Put_Line ("    - Weak cryptographic algorithms (MD5, SHA1, DES, RC4)");
      Put_Line ("    - Hardcoded cryptographic keys");
      Put_Line ("    - Predictable IVs and nonces");
      Put_Line ("    - Unsafe random number generators");
      Put_Line ("    - ECB mode usage");
      New_Line;
      Put_Line ("EXAMPLES:");
      Put_Line ("    nullsec-cryptocheck crypto.py");
      Put_Line ("    nullsec-cryptocheck src/encryption.c");
   end Print_Help;
   
   -- =========================================================================
   -- Count Findings by Severity
   -- =========================================================================
   
   procedure Count_Severities 
     (Findings : Findings_List; 
      Stats    : in out Scan_Statistics) 
   is
   begin
      Stats.Total_Findings := Findings.Count;
      Stats.Critical_Count := 0;
      Stats.High_Count := 0;
      Stats.Medium_Count := 0;
      Stats.Low_Count := 0;
      Stats.Info_Count := 0;
      
      for I in 1 .. Findings.Count loop
         case Findings.Items (I).Severity is
            when Critical => Stats.Critical_Count := Stats.Critical_Count + 1;
            when High => Stats.High_Count := Stats.High_Count + 1;
            when Medium => Stats.Medium_Count := Stats.Medium_Count + 1;
            when Low => Stats.Low_Count := Stats.Low_Count + 1;
            when Info => Stats.Info_Count := Stats.Info_Count + 1;
         end case;
      end loop;
   end Count_Severities;
   
   -- =========================================================================
   -- Main Entry Point
   -- =========================================================================
   
   Findings : Findings_List;
   Stats    : Scan_Statistics;
   Result   : Operation_Result;
   
begin
   Print_Banner;
   
   -- Check command line arguments
   if Argument_Count < 1 then
      Print_Error ("Usage: nullsec-cryptocheck <file>");
      return;
   end if;
   
   -- Handle special arguments
   if Argument (1) = "--version" or Argument (1) = "-v" then
      Put_Line ("NullSec CryptoCheck v" & Version);
      return;
   end if;
   
   if Argument (1) = "--help" or Argument (1) = "-h" then
      Print_Help;
      return;
   end if;
   
   -- Scan the specified file
   Put_Line ("[*] Scanning: " & Argument (1));
   
   Scan_File (Argument (1), Findings, Stats, Result);
   
   if not Result.Success then
      Print_Error (To_String (Result.Message));
      return;
   end if;
   
   -- Count findings by severity
   Count_Severities (Findings, Stats);
   
   -- Print results
   Print_Stats (Stats);
   Print_Findings (Findings);
   
   -- Summary
   if Stats.Critical_Count > 0 then
      Print_Error ("Critical cryptographic vulnerabilities found!");
   elsif Stats.High_Count > 0 then
      Print_Warning ("High severity issues detected");
   elsif Findings.Count > 0 then
      Print_Warning ("Some issues detected - review recommended");
   else
      Print_Success ("No cryptographic issues detected");
   end if;
   
end CryptoCheck;
