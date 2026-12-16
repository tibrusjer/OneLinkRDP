using System;
using System.Runtime.Serialization;

namespace SecureRdpManager
{
    [DataContract]
    public enum CertVerificationMode
    {
        [EnumMember]
        Strict = 2,

        [EnumMember]
        Warn = 1
    }

    [DataContract]
    public enum DisplayMode
    {
        [EnumMember]
        Fullscreen = 0,

        [EnumMember]
        AllMonitors = 1,

        [EnumMember]
        Windowed1920x1080 = 2,

        [EnumMember]
        Windowed1440x900 = 3
    }

    [DataContract]
    public class ConnectionProfile
    {
        [DataMember]
        public string Id { get; set; }

        [DataMember]
        public string Name { get; set; }

        [DataMember]
        public string Host { get; set; }

        [DataMember]
        public int Port { get; set; }

        [DataMember]
        public string Username { get; set; }

        [DataMember]
        public bool AdminSession { get; set; }

        [DataMember]
        public bool RequireNla { get; set; }

        [DataMember]
        public CertVerificationMode CertVerification { get; set; }

        [DataMember]
        public bool UseRdGateway { get; set; }

        [DataMember]
        public string GatewayHost { get; set; }

        [DataMember]
        public bool AllowClipboard { get; set; }

        [DataMember]
        public bool AllowLocalDrives { get; set; }

        [DataMember]
        public DisplayMode Display { get; set; }

        [DataMember]
        public string Notes { get; set; }

        [DataMember]
        public string LastConnectedUtc { get; set; }

        public ConnectionProfile()
        {
            Id = Guid.NewGuid().ToString("N");
            Name = "Work PC (Admin)";
            Host = "";
            Port = 3389;
            Username = "";
            AdminSession = true;
            RequireNla = true;
            CertVerification = CertVerificationMode.Strict;
            UseRdGateway = false;
            GatewayHost = "";
            AllowClipboard = false;
            AllowLocalDrives = false;
            Display = DisplayMode.Fullscreen;
            Notes = "";
            LastConnectedUtc = "";
        }

        public ConnectionProfile Clone()
        {
            return new ConnectionProfile
            {
                Id = this.Id,
                Name = this.Name,
                Host = this.Host,
                Port = this.Port,
                Username = this.Username,
                AdminSession = this.AdminSession,
                RequireNla = this.RequireNla,
                CertVerification = this.CertVerification,
                UseRdGateway = this.UseRdGateway,
                GatewayHost = this.GatewayHost,
                AllowClipboard = this.AllowClipboard,
                AllowLocalDrives = this.AllowLocalDrives,
                Display = this.Display,
                Notes = this.Notes,
                LastConnectedUtc = this.LastConnectedUtc
            };
        }

        public override string ToString()
        {
            string hostLabel = string.IsNullOrWhiteSpace(Host) ? "(no host set)" : Host;
            string adminTag = AdminSession ? " [ADMIN]" : "";
            return string.Format("{0}{1}\n{2}:{3}", Name, adminTag, hostLabel, Port);
        }
    }
}
