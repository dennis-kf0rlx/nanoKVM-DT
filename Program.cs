using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkScanner
{
    class NetworkScannerProgram
    {
        // Constants for default IP range, max threads, and target MAC prefix
        private const int START_IP = 1;
        private const int END_IP = 254;
        private const int MAX_THREADS = 64;
        private const string TARGET_MAC_PREFIX = "48-DA-35";

        // Pings a single IP address using the system ping command
        static void PingIp(string ip)
        {
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = "ping",
                Arguments = $"-n 1 -w 100 {ip}", // Ping once, 100ms timeout
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using (Process process = Process.Start(psi))
            {
                process.WaitForExit(); // Wait for ping to complete
            }
        }

        // Launches the default web browser to the given IP address
        static void LaunchBrowser(string ipAddress)
        {
            string url = $"http://{ipAddress}";
            Console.WriteLine($"Launching browser to {url}...");
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }

        // Detects the local subnet by examining network interfaces
        private static string GetLocalSubnet()
        {
            var adapters = new List<(string Name, string Subnet)>();

            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                // Only consider active, non-loopback interfaces
                if (ni.OperationalStatus == OperationalStatus.Up &&
                    ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                {
                    foreach (UnicastIPAddressInformation ip in ni.GetIPProperties().UnicastAddresses)
                    {
                        // Only consider IPv4 addresses
                        if (ip.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            string[] octets = ip.Address.ToString().Split('.');
                            if (octets.Length == 4)
                            {
                                // Use the first three octets as the subnet
                                string subnet = $"{octets[0]}.{octets[1]}.{octets[2]}.";
                                adapters.Add(($"{ni.Name} ({ip.Address})", subnet));
                            }
                        }
                    }
                }
            }

            if (adapters.Count == 0)
                return null; // No suitable adapters found
            if (adapters.Count == 1)
                return adapters[0].Subnet; // Only one adapter, use it

            // If multiple adapters, prompt user to select one
            Console.WriteLine("Multiple network adapters found:");
            for (int i = 0; i < adapters.Count; i++)
            {
                Console.WriteLine($"{i + 1}: {adapters[i].Name}");
            }
            Console.Write("Select an adapter to use (enter number): ");
            string input = Console.ReadLine();
            if (int.TryParse(input, out int selection) && selection >= 1 && selection <= adapters.Count)
            {
                return adapters[selection - 1].Subnet;
            }
            Console.WriteLine("Invalid selection.");
            return null;
        }

        // Main entry point
        static async Task Main(string[] args)
        {
            // Default values for arguments
            string subnet = null;
            int startIp = START_IP;
            int endIp = END_IP;
            string macPrefix = TARGET_MAC_PREFIX;
            bool skipBrowser = false;

            // Parse command line arguments
            for (int i = 0; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "-subnet":
                        if (i + 1 < args.Length) subnet = args[++i];
                        break;
                    case "-start":
                        if (i + 1 < args.Length && int.TryParse(args[++i], out int s)) startIp = s;
                        break;
                    case "-end":
                        if (i + 1 < args.Length && int.TryParse(args[++i], out int e)) endIp = e;
                        break;
                    case "-mac":
                        if (i + 1 < args.Length) macPrefix = args[++i];
                        break;
                    case "-nb":
                        skipBrowser = true;
                        break;
                }
            }

            // Enforce startIp and endIp maximum
            if (startIp > 255)
            {
                Console.WriteLine("\n\nError: -start value cannot be greater than 255.\n\n");
                return;
            }
            if (endIp > 255)
            {
                Console.WriteLine("\n\nError: -end value cannot be greater than 255.\n\n");
                return;
            }
            if (startIp > endIp)
            {
                Console.WriteLine("\n\nError: -start value cannot be greater than -end value.\n\n");
                return;
            }

            // Show help and exit if -? is provided
            if (args.Length > 0 && args[0] == "-?")
            {
                Console.WriteLine("\n\nThe program accepts multiple command line arguments:\n");
                Console.WriteLine("-? \t\tDisplay this text.");
                Console.WriteLine("-nb \t\tSkip launching the browser.");
                Console.WriteLine("-subnet \tSpecify subnet to search i.e., 192.168.22.41");
                Console.WriteLine("-start \t\tStarting IP Range. 0 to 254");
                Console.WriteLine("-end\t\tEnding IP Range. 0 to 254)");
                Console.WriteLine("-mac\t\tEnter first 3 bytes of MAC address to search for i.e.,1F-2F-3F\n\n");
                return;
            }

            // Normalize subnet to always end with a dot and be 3 octets
            if (!string.IsNullOrEmpty(subnet))
            {
                var octets = subnet.Split('.');
                if (octets.Length == 4)
                    subnet = $"{octets[0]}.{octets[1]}.{octets[2]}.";
                else if (!subnet.EndsWith("."))
                    subnet += ".";
            }

            // If subnet is still null, try to detect it
            if (string.IsNullOrEmpty(subnet))
                subnet = GetLocalSubnet();
            if (string.IsNullOrEmpty(subnet))
            {
                Console.WriteLine("Could not detect local subnet.");
                return;
            }
            Console.WriteLine("\n\n");
            Console.WriteLine($"Pinging subnet {subnet}0/24 to populate ARP table...");

            // Use a semaphore to limit the number of concurrent ping tasks
            SemaphoreSlim semaphore = new SemaphoreSlim(MAX_THREADS, MAX_THREADS);
            List<Task> tasks = new List<Task>();

            // Launch ping tasks for each IP in the specified range
            for (int i = startIp; i <= endIp; i++)
            {
                await semaphore.WaitAsync(); // Wait for an available slot
                string ipAddress = $"{subnet}{i}";

                tasks.Add(Task.Run(() =>
                {
                    try
                    {
                        PingIp(ipAddress);
                    }
                    finally
                    {
                        semaphore.Release(); // Release the slot
                    }
                }));
            }

            await Task.WhenAll(tasks); // Wait for all pings to complete
            Console.WriteLine($"\n\n");
            Console.WriteLine($"Searching IP range: {subnet}{startIp} - {subnet}{endIp}");
            Console.WriteLine($"Scanning ARP table for MAC addresses starting with {macPrefix}...\n");

            // Prepare to run the arp command to read the ARP table
            ProcessStartInfo arpPsi = new ProcessStartInfo
            {
                FileName = "arp",
                Arguments = "-a",
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            List<string> foundIps = new List<string>();
            using (Process arpProcess = Process.Start(arpPsi))
            {
                string arpOutput = arpProcess.StandardOutput.ReadToEnd();
                arpProcess.WaitForExit();

                // Regex to extract IP and MAC address pairs from arp output
                string pattern = @"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9a-fA-F-]+)";
                MatchCollection matches = Regex.Matches(arpOutput, pattern);

                foreach (Match match in matches)
                {
                    string ip = match.Groups[1].Value;
                    string mac = match.Groups[2].Value;

                    // Check if MAC matches the prefix and IP is in the scanned range
                    if (mac.StartsWith(macPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        string[] ipParts = ip.Split('.');
                        if (ipParts.Length == 4 && int.TryParse(ipParts[3], out int lastOctet))
                        {
                            if (lastOctet >= startIp && lastOctet <= endIp)
                            {
                                Console.WriteLine($"\nsiSpeed MAC {macPrefix} found!");
                                Console.WriteLine($"FOUND: IP: {ip}  MAC: {mac}\n");
                                foundIps.Add(ip);
                            }
                        }
                    }
                }
            }

            // Handle results: launch browser or print found IPs
            if (foundIps.Count == 1)
            {
                if (!skipBrowser)
                {
                    LaunchBrowser(foundIps[0]);
                }
                else
                {
                    Console.WriteLine($"Found device IP: {foundIps[0]}");
                }
            }
            else if (foundIps.Count > 1)
            {
                Console.WriteLine("Multiple devices found:");
                for (int i = 0; i < foundIps.Count; i++)
                {
                    Console.WriteLine($"{i + 1}: {foundIps[i]}");
                }
                if (!skipBrowser)
                {
                    Console.Write("Select a device to launch (enter number): ");
                    string input = Console.ReadLine();
                    if (int.TryParse(input, out int selection) && selection >= 1 && selection <= foundIps.Count)
                    {
                        LaunchBrowser(foundIps[selection - 1]);
                    }
                    else
                    {
                        Console.WriteLine("Invalid selection. Exiting.");
                    }
                }
            }
            else
            {
                Console.WriteLine($"No device with MAC {macPrefix} found on this subnet. ");
            }

            Console.WriteLine("Done.\n\n");
        }
    }
}
