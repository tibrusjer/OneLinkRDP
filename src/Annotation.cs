using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace SecureRdpManager
{
    public enum AnnotationOp : byte
    {
        StrokeStart = 1, // color + first points
        StrokePoints = 2, // more points for the current stroke
        Clear = 3
    }

    /// <summary>A drawing from the viewer, in the host's desktop pixels.</summary>
    public sealed class AnnotationEvent
    {
        public AnnotationOp Op;
        public uint Color; // ARGB
        public List<int> Points = new List<int>(); // x0, y0, x1, y1, ...

        /// <summary>Compact text form for the agent pipe: "op;color;x,y,x,y".</summary>
        public string ToWire()
        {
            var sb = new StringBuilder();
            sb.Append((int)Op).Append(';').Append(Color.ToString(CultureInfo.InvariantCulture)).Append(';');
            for (int i = 0; i < Points.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(Points[i].ToString(CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        public static AnnotationEvent FromWire(string wire)
        {
            if (string.IsNullOrEmpty(wire) || wire.Length > 16384) return null;
            string[] parts = wire.Split(';');
            int op; uint color;
            if (parts.Length != 3 || !int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out op) ||
                op < 1 || op > 3 || !uint.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out color)) return null;
            var e = new AnnotationEvent { Op = (AnnotationOp)op, Color = color };
            if (parts[2].Length > 0)
            {
                foreach (string p in parts[2].Split(','))
                {
                    int v;
                    if (!int.TryParse(p, NumberStyles.Integer, CultureInfo.InvariantCulture, out v)) return null;
                    e.Points.Add(v);
                }
            }
            return e.Points.Count % 2 == 0 ? e : null;
        }
    }

    /// <summary>
    /// Packet 38 (viewer -> host): byte op, uint32 ARGB color, then up to <see cref="MaxPoints"/> pairs of
    /// ushort x, y normalised 0..65535 across the monitor the viewer is looking at.
    /// </summary>
    public static class AnnotationCodec
    {
        public const int MaxPoints = 256;
        public const uint DefaultColor = 0xFFEF4444; // red, like the app's danger colour

        public static byte[] Encode(AnnotationOp op, uint color, IList<ushort> points)
        {
            int pairs = points == null ? 0 : Math.Min(points.Count / 2, MaxPoints);
            byte[] b = new byte[5 + pairs * 4];
            b[0] = (byte)op;
            Buffer.BlockCopy(BitConverter.GetBytes(color), 0, b, 1, 4);
            for (int i = 0; i < pairs * 2; i++)
                Buffer.BlockCopy(BitConverter.GetBytes(points[i]), 0, b, 5 + i * 2, 2);
            return b;
        }

        public static bool TryDecode(byte[] payload, out AnnotationOp op, out uint color, out List<ushort> points)
        {
            op = 0; color = 0; points = null;
            if (payload == null || payload.Length < 5 || (payload.Length - 5) % 4 != 0 || (payload.Length - 5) / 4 > MaxPoints) return false;
            if (payload[0] < 1 || payload[0] > 3) return false;
            op = (AnnotationOp)payload[0];
            color = BitConverter.ToUInt32(payload, 1) | 0xFF000000; // always opaque
            points = new List<ushort>((payload.Length - 5) / 2);
            for (int i = 5; i < payload.Length; i += 2) points.Add(BitConverter.ToUInt16(payload, i));
            return true;
        }

        /// <summary>Normalised monitor coordinates to desktop pixels.</summary>
        public static void ToPixels(ushort nx, ushort ny, MonitorDescriptor m, out int x, out int y)
        {
            x = m.Left + (int)Math.Round(nx / 65535.0 * (m.Width - 1));
            y = m.Top + (int)Math.Round(ny / 65535.0 * (m.Height - 1));
        }
    }
}
