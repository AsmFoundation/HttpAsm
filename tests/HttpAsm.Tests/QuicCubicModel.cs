// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// CUBIC (RFC 9438) as the tests reckon it, from the RFC's own formulas in the integer conventions httpasm.h documents
/// (M4 step 5c): windows in octets, times in microseconds, a datagram max_datagram_size. The curve W_cubic(t) = C (t -
/// K)^3 + W_max with C = 0.4 datagrams / s^3 (Figure 1, 5.1-10#2) is 2 x mds x d^3 / (5 x 10^18) octets for d = |t - K|
/// microseconds, floored; K comes from Figure 2 by a floating-point cube root corrected to the exact integer - a way
/// unlike the library's bit-by-bit search, which a disagreement between the two would show. The rest - W_est's whole
/// datagrams counted at alpha 9/17 or 1 (Figure 4, 4.3-11), the target held to [cwnd, 1.5 cwnd] (4.2), N x (target -
/// cwnd) / cwnd with its remainder kept (4.4, 4.5), the cut of Figure 5 with fast convergence (4.7) - is the
/// arithmetic the library documents, step for step, so a case can assert every field of the state after each
/// acknowledgment. Footgun: the model is only as independent as its reading of the RFC - the cases that check RFC
/// properties (the plateau near t = K, Reno's pace, the cut's ratios) stand beside the step-for-step ones for that reason.
/// </summary>
internal static class CubicModel
{
    /// <summary>The window's ceiling (QC_WINDOW_MAX), any controller's.</summary>
    public const ulong WindowMax = 1UL << 48;

    /// <summary>The cube term's divisor: C x mds x d^3 / 10^18 = 2 x mds x d^3 / (5 x 10^18).</summary>
    private const ulong CubeDen = 5_000_000_000_000_000_000UL;

    /// <summary>|t - K| at most, microseconds (QC_D_MAX).</summary>
    private const ulong DMax = 0xFFFF_FFFFUL;

    /// <summary>t at most, microseconds (QC_T_MAX).</summary>
    private const ulong TMax = 1UL << 40;

    /// <summary>kInitialRtt (RFC 9002 6.2.2): the RTT before any sample.</summary>
    private const ulong InitialRtt = 333_000;

    /// <summary>CB_EPOCH: a congestion avoidance stage runs.</summary>
    private const int Stage = 0x01;

    /// <summary>CB_RESTART: the next stage starts with K 0 and W_max the window.</summary>
    private const int Restart = 0x02;

    /// <summary>The library's CUBIC state (conn.inc's 5c tail and the window and threshold of 5b's).</summary>
    /// <param name="Window">cwnd.</param>
    /// <param name="Threshold">ssthresh (ulong.MaxValue: infinite).</param>
    /// <param name="Wmax">W_max.</param>
    /// <param name="Prior">cwnd_prior.</param>
    /// <param name="K">K, signed microseconds.</param>
    /// <param name="Epoch">t_epoch (meaningful under CB_EPOCH).</param>
    /// <param name="West">W_est.</param>
    /// <param name="WestAcked">W_est's octets toward its next datagram, times 9 or 17.</param>
    /// <param name="Rem">The window's growth short of a whole octet, in 1/cwnd octets.</param>
    /// <param name="Flags">CB_*.</param>
    public readonly record struct State(ulong Window, ulong Threshold, ulong Wmax, ulong Prior, long K, ulong Epoch, ulong West,
        ulong WestAcked, ulong Rem, int Flags);

    /// <summary>The cube term for a distance from K: 2 x mds x d^3 / (5 x 10^18), floored.</summary>
    /// <param name="d">|t - K|, microseconds (below 2^32).</param>
    /// <param name="mds">max_datagram_size.</param>
    /// <returns>Octets.</returns>
    public static ulong Term(ulong d, ulong mds) => (ulong)((UInt128)2 * mds * d * d * d / CubeDen);

    /// <summary>W_cubic(t) (Figure 1): t held to 2^40, |t - K| below 2^32, the term added past K and taken away before it,
    /// none below 0.</summary>
    /// <param name="t">The time since t_epoch, microseconds.</param>
    /// <param name="s">The state (its K and W_max).</param>
    /// <param name="mds">max_datagram_size.</param>
    /// <returns>Octets.</returns>
    public static ulong W(ulong t, State s, ulong mds)
    {
        long d = (long)Math.Min(t, TMax) - s.K;
        ulong term = Term(Math.Min((ulong)Math.Abs(d), DMax), mds);
        return d >= 0 ? s.Wmax + term : s.Wmax >= term ? s.Wmax - term : 0;
    }

    /// <summary>|K| for a difference |W_max - cwnd_epoch| (Figure 2): the cube root of difference / (C x mds) seconds, by
    /// floating point, then corrected to the largest microsecond count K below 2^32 with 2 x mds x K^3 at most 5 x 10^18 x
    /// the difference.</summary>
    /// <param name="delta">The difference's magnitude, octets.</param>
    /// <param name="mds">max_datagram_size.</param>
    /// <returns>Microseconds.</returns>
    public static ulong KMagnitude(ulong delta, ulong mds)
    {
        UInt128 bound = (UInt128)CubeDen * delta;
        bool Within(ulong k) => (UInt128)2 * mds * k * k * k <= bound;
        ulong k = (ulong)Math.Min(DMax, Math.Floor(Math.Cbrt(delta / (0.4 * mds)) * 1e6));
        while (k > 0 && !Within(k))
        {
            k--;
        }

        while (k < DMax && Within(k + 1))
        {
            k++;
        }

        return k;
    }

    /// <summary>The RTT CUBIC's target looks ahead by (qc_srtt): smoothed_rtt held to [1, 2^40], kInitialRtt before any
    /// sample.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds.</returns>
    public static ulong Srtt(QuicEndpoint e) =>
        QuicPaths.RttFlags(e) == 0 ? InitialRtt : Math.Clamp(QuicPaths.SmoothedRtt(e), 1, 1UL << 40);

    /// <summary>A congestion avoidance stage begins (4.2): t_epoch now, W_est the window and its count and the growth's
    /// remainder none; K by Figure 2, signed - or, after persistent congestion or HyStart++'s loss-free exit (CB_RESTART),
    /// K 0 and W_max the window.</summary>
    /// <param name="s">The state before.</param>
    /// <param name="now">The time.</param>
    /// <param name="mds">max_datagram_size.</param>
    /// <returns>The state after.</returns>
    public static State Begin(State s, ulong now, ulong mds)
    {
        ulong wmax = s.Wmax;
        long k = 0;
        if ((s.Flags & Restart) != 0)
        {
            wmax = s.Window;
        }
        else if (wmax > s.Window)
        {
            k = (long)KMagnitude(wmax - s.Window, mds);
        }
        else if (wmax < s.Window)
        {
            k = -(long)KMagnitude(s.Window - wmax, mds);
        }

        return s with { Wmax = wmax, K = k, Epoch = now, West = s.Window, WestAcked = 0, Rem = 0, Flags = (s.Flags & ~Restart) | Stage };
    }

    /// <summary>
    /// An acknowledgment of <paramref name="n"/> octets in congestion avoidance (4.2-4.5), the stage begun first when none
    /// runs: W_est grows by whole datagrams (alpha 9/17 below cwnd_prior, 1 from it: the octets times 9 or 17 against 17
    /// windows each), then W_cubic(t) below W_est takes the window to W_est (never lower), else the window moves N x (target
    /// - cwnd) / cwnd toward the target - W_cubic(t + RTT) held below 1.5 windows and the ceiling, the window at least -,
    /// the remainder kept, never past the target.
    /// </summary>
    /// <param name="s">The state before.</param>
    /// <param name="n">The octets acknowledged that may grow the window.</param>
    /// <param name="now">The acknowledgment's time.</param>
    /// <param name="srtt">The RTT the target looks ahead by (<see cref="Srtt"/> after the acknowledgment's sample).</param>
    /// <param name="mds">max_datagram_size.</param>
    /// <returns>The state after.</returns>
    public static State Acked(State s, ulong n, ulong now, ulong srtt, ulong mds)
    {
        if ((s.Flags & Stage) == 0)
        {
            s = Begin(s, now, mds);
        }

        ulong t = now >= s.Epoch ? now - s.Epoch : 0;
        ulong acc = (n * (s.West < s.Prior ? 9UL : 17UL)) + s.WestAcked;
        ulong per = 17 * s.Window;
        ulong west = Math.Min(s.West + (acc / per * mds), WindowMax);
        s = s with { West = west, WestAcked = acc % per };
        if (W(t, s, mds) < west)
        {
            return s with { Window = Math.Max(s.Window, west) };
        }

        ulong ahead = t + srtt < t ? ulong.MaxValue : t + srtt;
        ulong target = Math.Max(Math.Min(Math.Min(W(ahead, s, mds), s.Window + (s.Window / 2)), WindowMax), s.Window);
        UInt128 num = ((UInt128)(target - s.Window) * n) + s.Rem;
        return s with { Window = Math.Min(s.Window + (ulong)(num / s.Window), target), Rem = (ulong)(num % s.Window) };
    }

    /// <summary>A congestion event (Figure 5, 4.7): cwnd_prior the window; W_max the window, or 0.85 of it below the last
    /// W_max (fast convergence); the threshold 0.7 of the window, two datagrams at least; the window the same product, at
    /// least two datagrams for a loss and one for an ECN-CE count, never raised; the stage ended, a restart with it.</summary>
    /// <param name="s">The state before.</param>
    /// <param name="mds">max_datagram_size.</param>
    /// <param name="ecn">An ECN-CE count grew (else a loss).</param>
    /// <returns>The state after.</returns>
    public static State Event(State s, ulong mds, bool ecn)
    {
        ulong beta = s.Window * 7 / 10;
        return s with
        {
            Prior = s.Window,
            Wmax = s.Window < s.Wmax ? s.Window * 17 / 20 : s.Window,
            Threshold = Math.Max(beta, 2 * mds),
            Window = Math.Min(Math.Max(beta, ecn ? mds : 2 * mds), s.Window),
            Flags = s.Flags & ~(Stage | Restart),
        };
    }
}
