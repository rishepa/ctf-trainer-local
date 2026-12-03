#!/usr/bin/env python3
"""
Standalone solver for "Lockpick" (Lattice iCE40 bitstream).

The secret payload is NOT hard-coded here.  This script
  1. parses files/lockpick.bin, checks its CRC-16-CCITT and extracts the
     512-byte BRAM initialisation table directly from the configuration
     bitstream (iCE40 1k BRAM layout),
  2. loads a compact netlist of the same circuit that was reconstructed
     offline from the bitstream with Project IceStorm (iceunpack +
     icebox_vlog), with all BRAM INIT values left blank, and
  3. cycle-accurately simulates that netlist, feeding it the BRAM table
     read from the real lockpick.bin.

Finally it prints the 29 ASCII bytes that the device drives onto its
display pins during the unlock sequence.

No external programs, packages or pre-computed flag are used.
"""

import os
import re
import base64
import zlib

# ---------------------------------------------------------------------------
# Recovered circuit netlist (comments stripped; every SB_RAM40_4K INIT_*
# block has been zeroed.  The real init data is extracted from the bitstream).
# ---------------------------------------------------------------------------
NETLIST_B85 = """
c-p;vZLcM_k=}Rxin$1&oeK;W&G({{g`!<KfZ;d+v<Cc9aAL(Pz`io<H5NgX|DNVkMY4*`bEaoK$N+QCIc&1{_OMuQWdHHU-
~IIu-@p5x|MJ71-o5|f?N5LG*LOes_+9?)_|AQJH+~=A(Ras(cR&91Uq?b{8EnFm!(S6D&AgI`t%S-DmjY>do-BdHt=1Ilnn0H}m
`0v$z9twFVa*YD3A&QBW;mN&Oiz%Yi{xv<VM@5L^yEyaCP!UKRH=2g<1CX+nX=SUmY&q*cUkK|E0%=3Cd4%%tO?~>%dzIr3AD7Em
Ug;hmtae{a!pwKeykn2Ov&;3AHVpwAO8HkT10RD{7>h9cYc{`>CGXnwhZm3M^-Pz-
+X94WBZfZpWObG_NNu|typNqLMs+Vu@F9}wWSu-SWa)DQ3;JoXjEdO5_{$otFr^Lz}{kOMr<WwE0Np>wRYZ8YiVj(Qfq0-
y)CI#lv=UWishC$x53CQUv53hElX}$a_z-R%U4>xrDZOSd}-
uMD^^;u(u$Q<tc+sRicu>@81Pn%S}|(Hs1>7Dj9M`o#cC^7Td~@T)mE&wVzm{ktypcvYAaSpF?V1J4~M@Ve*^wT{7v|q@webFX8V
`~9Ev&=btvjk)S;+DQHP=o6oABeHwXY64#04pv$SD$fQ5@7A3;8XJZ90wGzdf#ji>{&>oC18fdHn}VO||3)?pT1J_Z3yrpw5PIdz
y+hgo%)R+mu-bLudut_-
j`%&o)ZI?S%a^g7J1!vwnm0>mo@1ZWb#1UpQw!|XcZRfX)BR);Bdm{W)ObaNU#rqN>pJtoj&0zIbAW77PAHR^bgVwE~S7m0B9GZ6
(beIC>2F>#)kIInS8<jCpAOn6@1yu2}eJ|If~v4E$6pMoT2&c~u#A?#}I9Vg>J%~*FnBLy?&F=IZXiZ*Y3e;Mt;)Ok#r$E0~IMUV
ONm@kj{@`d>l+E!=~z@&Lhn#ZJhEJ}}6=`m{_>(XQHJTYgR1PBB$jULnJu{=E{(_=C{R;b66daO}jCxOZw5-
bwa8xCfTedjzA68>iVEg#G-+V{`FS26Jc%Qd+0L2sxh)8)U&5|E|w;q!0A-
!!>1Dq{}JEEqgEM6R>%zhmb;pX3i}=Y0!lvU;r0fE60BLPG+1@ZA8$8vua-
2n0YN<VgTH2*5$W`VCmWA(szkcc1(Exp{z8;qQ|akP(240AvIpBLEozD>(oZ0iXx~MVKo&02u+u2$Vi(+2KqWvm;v=;1K|i0C<Et
NdY4P7zw~g07e2Z5-RU}^@9;Urr2?Ah-!6r+2c&bCJ4+#U?xt?NEXL`J^muQ8&e-
0Pb7^g?m~(ZPo`k<7Qrf_2Qdf(v9XOIs>~*KN#)E?@E033_JRmtMgTJcm=VB?0A`%Pi~wc?Fe88&SvX+nAhHwy0@zF<iv)8siC{?
)n@MC*0h>w0W)c$!BoF{>BVZfTBmnG2U^fE0G1U)R@KPdI7q(h1fH(rgF;8+pa>Py)!OkLfq6qv(;5UM)ML;(Ky0J_Gz;6V8Bk&u
6-
w6Ch;5UM)ML;(a3rUjzI9mi~i`bQ7L+y`$`u+`4c>8qn>E$!XXOz!Q3_r3Y7WpLk>_pw5ind{K#LC~%&KgGBus9+XN5tZYSRApkk
OwIbyfZ<<N#LOA7z7elL&9oESPcncPQs3v4i*zZ0If+_6v<5jSRV<yWx{TmAnYXUnF)Jl!k(G15E2$b@{<5I(FEZ*VgF2ke**jy;
GY7^ryv0Mr!Wa%4J2%_3Gh#Ve**jy;GY2h1o$VwKgCG^Yam4s0Q?i+p8)^FqB7v00RIH|r!)zO&<p~Ae`1lDWoEGM1lFCvx)XNql
qUh8K4liWK>&bH0DJ=A69At8_yoYGG6?|n2@E>{@CkrV0DJ=A69At8_yoWwngoFQgsnUQ@QGOJ2LZ6@1SBRPF#(BbA~6Ap2}n#pV
geFVWxatF2WSpJVg?fPL}CUKGmw~p#0(^6ATa}p8A!}PVg?fPL}CUKGmw~p#0(^6ATa}p*|Y8f0zhJ(NX$TD1`;!nn1RF$BxWEn1
Bn?(%s^tENX$TD1`;!nn1RF$BxWEn1Bn?(%s^tENX$TD1`;!nn1RF$BxWEn1Bn?(%!#$INdQR9Kw<_GGmw~p#LVg&>u*3}W;JdiF
$0NN6gv=L)sA&LATa}p8A!}PVxCCMKw<_Gb79pG1c1a0BxWEn1Bn?(%oB+jNX$TD1`;!|atQ)JVg?d3keGqQJdv1z#0(^6ATa}px
w3lN2oxZ(0Eq=iEE9<ZNGw2N0TK(4Sb)R=Bo@cYEeHUKWg@Wvi3Lb3Kw<$B3y@fV!~!H1&+0J<Oe7W{u>gq$NGw2N0TK(4Sb)R=B
$mJm_9Or#79g<zi3Lb3Kw<$B3y@fV!~!IiiNpdV79g<zi3Lb3Kw<$B3y@fV!~!IiiNumv(+2?{u>gq$NGw2N0TK(4Sb)SbkywDll
G#=O0zhH`5(|)6*u=m#1~xKGBo?+cu(3g`4Isew1|YEji3Lb3Kw_ClEI?ub5(|)6i0u_103;S5u>gq$NGubH1xPGFVgV8hkXR~PJ
Q@K45(!8oAdw~#2}mR$k$^-
35(!8oAdwu~OF#ffq=`fV5(!8oAd!GX0ul*GBp{JITU<b3B9VYZ0ul*GBp{K1L;?~CNF*SU0^4jR0U(ipL;?~CNF*SUfJ6ck2}mR
$ktPxeNF*SUfJ6ck2}mR$k$^-35(!A8i9||lJOTkAk$^-
35(!8oAd!GX0upH=k$^<XY<>a(Ad!GX0ul*GBp{K1M4Ct>Ad!GXDr~?40U(ipL}IfS+r8NEHIYbc|6&6eTfoEw1_D4L0f_`85|Bs
}i3B7PkVrrx0f|)Eh}H;HAh8086-
cZTi4{n!Kw<?FE09=$#0n%<$0j%s021p&Vg(W_kXV7l3M5t_u>y$|NUWZXcpxy5Sb@X}Bvv4?0*Mt!tUzJ~5-
X5c1DgRS0U)sgi4{n!Kw<?FE09=$#0n%<AhAv)Rv@tgi4{n!Kw<?FE09=$#0n%<AhAv)*2MNm5C9S@kXV7l3M5t_vF6iY@#pV<e=
4}|{^1=I0QpSvndP&{XO&NP^e>LTbRUoTg-
l#S_wcCaUgd@>rne!hOx2L2ktxq)_+ZR0HyWo}aQ+&t_kMf}<69cvdT(7Al)@+xMu`x|x1{R{d8AKDG`@{i#4(6z)RRU%X;4XJ^e
*(ij!})K_fhwrMoVe*jYjQt)KtgQI@()%d;Q^5-~5qAdQr32Obq?O7+gOF*ZV=v_XhYexPA<-
=fUljjiK^msC*oy;wTkIJu!}NqoHxs9S6Onf#JvS`!pz}K`9MNV@iCVlGFA%zjf;2aN`@PdV=dTgG=LE9^cCNM&sL{>E|S~A8tGd
<6G2~4Lk=wsu;))V?x51kT8ZZjA0C87(*Ooqv_Nb)R20c;?dKh8>`yM)c*D_fBE6}Z&2CJ1UC~hPpC>L)#fNM*&OHAVRO_dMgI98
zx(#<U&Ygj^~-nv;r$nX|LxDe{^q-
1{r7Kv{@%TQ_~P$>^X)Hw{d4vE7ys=Szy9ucf6nmV{mbz;{u}h%XQt;rGrjPc>BY}XFMVcu`7_fipP3$gW_tBA)BE}})BDHIOz)p
QGrey<GrgaGW_thSGtv9v_1&L;`^VTMw({=emB0D=n{U2-|9{-y{g0Dz|NH;`-`3D?ue6#-
VRJWOgoP74O)QGA7{USyX#MKzfBxm)-
mDvq{>?XE|N86yFExG3HFYaLJJ7q0pIz?V!q0B?ZrW#udpGQ}E54ie**!mu{Oq%zrvB4m&%ONl`*Rb<w}1MtzdV2V{$0L)J2HIB8
Rn1oJznJmkJ{29`k{9^v1}6SCNX0-UlSqlt%*5q5({k->xSlOm)j(|P4N=kE-
`Ns<EHNgvg4XqHi_hRiM!&oD}HLyyTn~izv+A3^{B?pfSgL?W;P+jzIzYZ|Eu<SO2zzH&(9Yq3qOO-@OpmsbV<hJ*Zx2kG#OMuL-
17t5Hd7WE1gKvI?5p4)S<6h7aWM6S|StYbZCt~Lk}(K%2duU5vEcP`HU!a5|>iybItZL^SReuEj&B#o3FbS8}S*f?C^1)1;=;PqO
<8-vxu!E$biJiqa6=5>a9&Y>d`Nweq#J*(7gI|nS%1X_iagLdbS-{#qWD0nRFO|XY!q+FSu76Um(5WAHDM<+l$UOv-Nyi(hth4q#
v}vb|}ffI$j5bhbK<BwMeT*`YrMh*&ICXlI7*hV~7ikqoDZkW5BqDXUGJKg);jqUF1jY$+JhgGC}(p5y6=bO#S(xa|NLFrD>-
+6+Ckck$&QtYI15JzO-N^;7S_a7owN`_@!+@;43T317v|Q7CK}Zv4LCdZTZMdqD4>6#4&YFAWeoD3`moiDrc8(5JuRFeZ@-
n&k#FhG8L)nh>A6IRxyB5^U6sSN?K-
HGjXSyC2}U#zR<l|r+wYNfB_h0WEQSe)wB1S&q5aU@tDgvkM%{JA+6kr*E%mEe7~@;7nN&d>bdrGw?#Ir@mjg<ijx5Y?8iK=jBQP
}QxOH_XVeEq`3&*Fig#x1L_zTxC&^Vs1|Bboa;Uj~OH!@MGI9v7NVW-zvqm)~2e|AAh?!di&Ee{~UUasZ%T$wO{kx)5bFX|b&-
WuXs&n6Cw&hT})uH#ak?BR{8ku^oJ>6}QmF~83+d~#8T9ook6Gj{g<{|Z&(pjpk#;Ow2p(ThHEi&j_0>Lw6nD>yVmttiRW#aMmL9
(Xkd6t~%Me0HTOBw^yCwJXJy(e1$q-
gkE6W_q^Y>!g!cb)vL{S0Vy&0ETOhhUDnn=^N)nLE^$t(iieOd&7$O{LGIEG*tia^}4xXC8wjn+ej9Y=}^ADMIvSOM{g)Ix4G@HR
@H?5L{L*Yg8-7>}fwJw9<ai1luKnuim?}p!W=VW09pq`E2q?3w_(jzbm-mwt<CPCwg9ECav%BtPk)~t4V=f!3L?wvaA!8$FxFFOR
^g#*%UF$1PD`CI3U~;3nDbs6jee!oFx<)TXSCui3cwQ<^(>Nt$t0m>p6FA3liXdJ-
x>#RH(2YgQ5p`xbLQH)4g)rY3v$R4m>?RZZ#@Sf22|6YMBRm+XB6HrZR+!BuxAL2)yQ1Nsvm;4+V98D9@0`)LdL&_erh$Gaj7f%}
Qq7b2^d@5!vROljo}$RL>nh+>&<beF<uptk(@}$U3sNd0Xa*!FMAN^_AUojZBw4@8d;Qy4%WaUn1`?NvEZiEe_6eD9&SWRdSanqE
0Pcp3<{*1_`s0l$@C@PDipKEs(`-
*K`VI6T$(oa&iK}oL)ukumrkB#E>ttYaUuOCKQzq$@79dn`KO0c{0q9+#I$p=(a#<o`<aFA&<$D=PxS5cy4MGMyrK2IEmr;)QNpt
4~k9A<(-mZQ&Sg8RtBZ6Q3c{bhH<E!UJ@n|gkgFaCOkm8A=6bVtsQmt_8$CAw~g}Fu0mbsidwMmy4HE<L`yqE)1hU?I@@E|tOD-
XmivK>VJSGwJ{*+U;h0v3!|w1Ky4xZv-EHNz8-
ipJdKkieb5%R7+FZLZsyEp)({`w97Zk8PwPQWJoX9No+F5YlLSXr8ix}EWl??=`FPz*`4T-
L2`Ke+Y+Ehl$R7P{CdM=%5matWHC5`z+&>}|R{ii8qMivhmrpPq&EPS)FB|<9+HQ7xumd*ZKtB6riThE1`#G~p|8Rtqe*>2@YXeU
ggqidU7y4`0GwKOtnF8K1c=ngenqH88gQ#vkUC6j)66KSSq&1y<FKyt3J`ir+DvuI(Y6NM9;2LKKCA~Hq0j+aPl21%?;$y?1Jv7I
R`^;ez|rFLc4SBJ=n=P@G`twon~V;87u+pgBeTQzd)#CKgR##JqYY5{(Rw@W`=SgeV|(BzKQX81s$%T88{?9(~(3>E_ltIuBYSc0
+3X=12`#J(~KPTez!?8bVMT?Tqe`!Kn*$s&#cUqsH_2Y<f}>rDH-SaNO2ZcD6Ww{_e8vcaP0BvPGI$T((g{N2!D7IQ{Vsl@J`I1g
e$1k1dYpP#y@7nUO;l6YOJS#E6H?4Od!;6M}f7nx{wW~_jw#p*(xbr)mHbXgc-VQq<yRb4eiV(+jaavq&~=tX!=FHNh)RN*<y@v9
jKsdPd0SgIe2nIW9JbV@AWl1MOSQrQ)2m$Dai(epILtQl&QB^C|)JyUJv)J;}?;SM@em!Gp2o*9^D8te>@f==s3Sud7SC+>kLa(e
8-
TX!c!b|)DBN$$=EUznE{(G81fW(Wprll5xt=}?xGV;WMFIHpXkRY_yjNO?P=+X5TQ?4@GcSHW%ONfk*?+$|KfZFwjw&OEg6>fVu1
l<(<f!1$rTCkN5!&e%(x+BG`owQ<;e)QVN~*0!@^=}Nl4j7StiHp3@xatSOWAg<Zs%a$*8vpqY4UfMBsfUOwuA$9>tEJZGg9Bb`7
oZPjLWE7tqlM&N{5k4#P%jryheUPjPb{>(6@CdfnlGzGl(NeYa@8!}#(qaro1G%!z)%{Oim@YZ(;hK(j5jXc@MYo#=@v3TOG>IVf
A&FsBhsnNb-z&2N7SWaSwOBbKd9$J_&wg=p?F{x9LZ1!NyfoP9W&3-(XFw+ozfF;~KKGnre`*(9JF{#Vz_7Wqm-tO|@DB1r)SfAp
=|Sxox<W&jonhpdWi8c3DoJ^3?7H~lkH=E$#zwxAfgig1kB`dDA8Uc_QL&!hC~Uwmmqd%lrw;C_a}CRq7`ubpslvfMmU6psz8j8R
<yeDkGIdojP6)TPDZb#NZUb00&ka%E)hROGX|t<$YyNqsgwdvwXj5s?rV>jA$<~yN0giQ4s~I+Z@Kt?IO}1`1Vz;C>JMmYzj6+tc
nZ;Z#%E8C?iEbi4uL@Dic3OnL!i^%zSlqjCrdp(RGr0uQ2*=?;@Z39a-}5i}?rk5-Vf~4<sNtLPczji#lIsPzHse;D8j-
Bz*epi*^Ck;+d8fG^`I$UI7E9ABn!$z<7~}ZI-2Efd-rc`iw?AHFrMnMLFntNyX|am=numt(X6S_`5VfGL4WAl86Ee&6BpoTFr2Q
eeHJ%QqNna(N-6i5JxkL$VvZ#WJoNY(G!ld2VVYjtlolZ1F<W-
iWg~@r=<WFrxXBs=b$h`4tr*HfAtNN5&k1X|>x{*X8jsmh@7_<=CGH43h6*EFp+J!N^ERJ}MhmogvXsGruSbdC!(jI(aBD|`Qhq`
s~<!*LAFPOr-
i*M}wG`Y%Rt&|wIWHQlKrLv3ekuTpay2rl!ELLp|TD9i%aI|%yLuX=MHEo^yWn^c4DH`v8?$+)g<3zHj882oY*6xsHix1l^K0HQH
6_ujqjXH4N9j5&ju69TDHC>b3@d+bkrlKX-wjnFVaLxIa(pLPdd4UOgdaaO9i;f1>CjFiL^Pz*qSU(>+Shi%J`B$FTZF@^bS?<xs
%4gCvzp(gOba;A4i^L3{_g67{ttOYBHe$OWXj_5etm1DqGzMGBW<ZW>7~iuor(0vbCHrj5>GqhH?vXg}+QJI=%&yK)lPf*gR-
s1fj4Jx5?s#ZY%}Kh=n>^R~?O{j5kC>EY=aCUOO$*V+2CT_<H)Rle8HunMg9+ml_ID<CH9SlvuChDHwhno>oIK;T!aaq@evH?0=A
LU|wWYgGhRVfezLHHQ*Mr@PPW6@ng~|-bo1&o`j1C=V5JX-LR!iY@BpV{#@{`3qh`{N_iKCXI&dV^_+>kvF%$aWK42v5H4`6dC1(
Qn{YYZY>1yDclVS8+oE8`>sW=@5gsyxHeFIJU!bpb{8TbWk-
!MRB31k=4S4R+bs^$zXdP}aYEG3ymS6iz{P=rPSsVw%Hxz=9_rnCL^!J{Lo<;PycqVw53aS{15wHb)gF8|SL6#@QTo%x%=+IXlV^
$}E&0)Ni{J&DnwY$lJhAUY;?pe#W87@E5lKiTO{)S`3Vtqd{%?tOfL!H%dGB$vK{ob>gt5WOL%inUb9=CAw_y?N&urOY>!0muJXh
+B@6^{jf~UI~%4K)9c;<Ssu6*j5VyNfGfTwQaiVfOT6=o&Ns7N!r<-
{T4_IMg6&i6afr;>GP@VfJA7>fapvIUT(<+$;}Fw0!Lov(8}frdPOL`~cNu!%Ww#!&Rl6k{B2^z!kW)9}Fp4=pVV8Wo;Uurq!ZRI
9n^8r*n!1*z5?3lON<G__SOjS~2A7Or82jQeS0~U$^kM6PH(N?v&x}O2@JD?X<ON4WjO)Q3CL57ex$YdH#m2&`C=9ciCpWopUo}v
%rrdZ;xv>YG;<<V}vf38(eIzj1?61rEOf*G?@277$dWhy;!e!;NXX~eJRQ4`dE$eC;%gtFAZPD)M<({d|J<ncq-
k8as7FdXGE4IBb0mdVqr^HLVQA^y%^N?l5Gt#~;Of=gq`j)LfKDG6)kr#Igt+XGxC`_N~$^$g_2zL4B5i+Xx#ctP+u1Dni%_*A^o
G>F5w&!e$iqMs8A{t!DKFGg0X0xl^jDs8kaQY-+VZXtPJ<nTmG|nXV_^gsHBw~x$14oouc;-DQVit_MIQ)|HC79zaC988E<75>-
>a2S_dlD^DMvT7r@L25;Z=&q3L4xYQw!+fDt_Zqo^k#GD<lT0c`_Uz>KNX{TZ4E#kzU;SbPbO{ln`{-G9*gg@IdT_#-
kn1l$#$fAEdD%g-A|Zi<#=l!UDag~va-
>&rSHaK+VSf}YSRL`(*n9P0+^A|os!V)RF!38_oASh<zLFyMPh=5J41ib5mGZiYGL~i!l<@k$R8=QP<~Lq?Q{<!2>SfeVy@Ept6I
Y^Z!k%(Q^rn$c5{|a>>M&33x}k|boSD2?|yQEsgPe6y^ciC8HIQGlys`d%q7jU*Ow}i@^iGC?l`*MNNF=FemV5howd8;dSyhxXW=
NmJUF*g9tTsD9tJP0)E}gHX?vxGHkW&G0ZO)MineAGl2BO}^k{YCy6;|`Zob(c#|^vVxTV|P&H3rJ=FQrw{wiv&+FH30qg9^9Xzi
Sj<wiK!)0%B>yQ{qfIlRQ<T@A!)G)Hug%?XAlYup@2*e!BhQwQ@1pl|a9bjdvQAfO&{j<s~CVEXH`SwK;-
)!Kkw_h@`|k<u5e7B;#uU#v|<PMxqY%R!bTNca6i7Z+SdeU_4r!-g{KrIEZ|08sceUEXbhbhs`XR-Njvc8B&-
hUx2e%GcfFdGP#2Wf;#*jp5(pXndw98|tx7N7ku5uBm9I(|${whly=;W#`+ZBkPzIoCMfp>cW@!k%<qp$XOO~8~0#aj-
#{f@75~WbGp|$*|@7Ud70F@yCJ10i<al0Mh2gGD9@0`5Ov2j7^}S!W7-
7u0nia%7nNmD#Ua}UyK%BoOn`j6!JFd^WX<tic6^VBm^H=>^;=1LpUqUj!FACEo!E`#RJ46xI7sY#rQ7$J+eEieE-DUiFN09OaLC
Eg`YhX%==)uC7Y_laBiRtCeLbrkk%nEqJWzNaSq)d+^<p*DmB=Kf-
7xEXzAw?JQ@hfZyiOevv4>HVoQ`OpdeW0vcj^}C^Zi9KfV{;8+qgd4e7Mt#xzI+tk{Fsz`^jErwHy@;d3#haWZT9b)8{tPKi6|L_
1U=^3Vpkf6BU6is+Y5J>0$H$h3%OP8@GB!zbsKP`AJj^g|4ydw4l#K@ASka0<L^aTMS3BwNA<9unv%*q!4R2p^!RIi%!kv#96ltx
XXdwB~EC#ESB*oqIu}`8phEG@x_*oS-wiE-&e%xl8ncecK2#f-
79^$?+1MLA%?iR*5nbgJW}vBITtFX2GhiO3s6;(MkvpBl~C^ND$!kTlo{vBb<~(H;-
7i&SN1Z5lm$3F+CLsM1iHOd@!}2j&K{WkcuuzrUq9-
WwevZMLp;RgDiZdp2kRlHm@Xk9*I<{qXlP2qWMf^9$78&Ypm|bY<F33^Y<rQ-
k=3s4+hc^XTJ5Q_B2la*T7pGis)sNu4)YBr7hO1uwc<bqLRdn)n0VwF^4PlT1A9S}dh$n{tu&54Ea$FumLYLvxuu33^XASm>fVli
Z9y(OjidNQ<KRQtXZp5rO8y^L6@-Jdn|;JK54TDe;Ybg~CYz~=5AvF8<|vJ8A+i?dqRc~#R-
EH#k(O*IlMNR&YQ?}6EwKa=lR^7At0v5TImo=mUFW^$!`YBt%E$JAst9td2~^eus<{V=W3GJ_O~6V8*<E5L*)r8<qTk4OF;^KX-
o%RdC<hAT^+a*+TwDW;l@PM*EB)+%T&A%Vxch}ZAsXhHqMR>?%lQIcA<06adkDNYXW{#$p*DERr`P^zXk1(ZdU=oSMwb}Jt%NuA!
$LOKfN58E<*1|Fnd5s1S4s0K9Xz(ptI8+$Hm~&3x62;u$@8r{P?vCWgNU|p6tBrhfQ76~XE;*{JIBoKRL49mEQXNnb!XH~>0Zuv4
bK7X9SXF=^fa{_%l|mJE$0Q>J0yker*1pRvR80;SWeet-
@8nzupw$&MXOM=9>LU^$FU+=ymA?)Iov`$sNQ+nFIRi;>n+CD2WxjZn77;#N!<pY)_RmDOq4(C8*`h}2<d^H-~xsbx-YjZ%1uwy?
KsO#Pb8KcYs#VS_YZRKmnTt-G8-g&*pp{_(vgLgS?P@IWqIv=8Hisr3Mr*$VeB>*eVy^{6zB&V+2LMz$rN>42~Ii6Qkt30zqY-
?nrL_AaoNX;+n#w`x3TUzh)3C7MRhSZZmy!b+AK{4J+|=>0msn}%Gy2KTh3V@pL4wMh!Oga%iIvn%SR-
t$<_UvQO7I3$c>6U5K(?2`IWa8E1izZZu)7=D4#*Z9{=&{_h?*abGbWMx~;c(rN^j!e@C^)ft6qwZY*1d8@ECP`w7nablSMoK;mu
6_WF<V`1%i$Lj~eXb5ZsaGI<1)Ro~g{dN`?PvyXSL>J#aPM%`c7^0(?m`Zo7N9P?f$X1Qy*E_W^0qdZhR#;L8{Ow@xeu9J;#=uuS
a>KnR*rRtjMHGpECCEocC-iFF_iIUTV-LbnoR2{ZjV!D^ZR@=z#+D+R7$1Hl4WHJrQ_8Qy%%pdYJ{Lhf@_O&1<L)i2gjOnxX81$6
)ClB9JT1}5H`sj`(b-l3UgudAJoek0O5)16|mQr8LJ(^{^n8TCBTwPgD$8WDD)FnvYMYdiM_Gr5)_B80j-KKhXy-
&pz;dcF;Eoteg8;=iKj+R-
v<7&yUoD9~PIy3LiaT1Sjs4C$7Mb2~R%iQFghsigyxuq>VbUb8h#;sGF)rZmAWrVx!vg*5U9$Mtg0g<rEJcis5^PSyw(tg+3!n?<
r`>GSk+R8<xGM>frr=e5rp@hX}Fv5<k&!8Fwv`#bsRlR>6XxFnn3bfOeIDPozbVAKd?=<(w)r>i?`!tJMDSm()da9x5^+lh%3%<p
krjE+*ulOGMW;Rn%xNvoZZhxgih<3+E#MFE|K8Dga7ftNRiIwNo*+zHML_fEA9QJ1UV}G;!vD|L_pxCi5wl-oM)8*>|in&f+E;8i
1yK{M!4?{rSF5t{dV;0a42{#&R&&gk2cSml*IHVfYxie1JZ=pFZf%~g{yV@J;AG{%@n%nQMFGyKWgxn~zP<~Lq?aq)QuJ>(iwC{7
LNUzr$TDBMUEf+`BI4->64WhlOaU1Ow>tp9*jX|Ggy~ZiOEcY0g{kMBHyj=Vd{DUU=r%gz^fCaSrNhG%9coc-K=`X>T;*d8-
?P@x<VzIjOVxG~z+<Bo6_Zyl$E>QvnIPhkbi6k6nFB2vIAbxxa_Z_oj3ir9K=3W*O8zi~qWDVPdX(7_h8lpMbw=2;u$hf9-
iEBCWT^>7gWd)Qmp+QgRrC<4Cy_>O~T~u`T!oZs96XV)5=b<K&kBb3Vj)1O1Fm3M}4PnXb{BpU$m%{shdiQ=N{v?TCo`5s)HnAJ9
nxLkOBEb~Xig6JA8~y!~U;cw)Ncc$-+JkC!pm%~Q-ySx91nN3}{=`4OY`ULmpP%=^+4eba+DCfE!nlF`+_%5P%8;7Q-
#_v1*1BS*`FPjuF=$<qGUv~q_~(~Roj28VN%J%m=xW+;U5y@u*o{Lcs#?R_wu(aM@1Nv120WN?=rJqFnVQ<~SyME3ON1Uk&ozamr
XV#1b4O<st5l!bSeB_p0-8XkSf8krmj>z)k5voDVcc((yq%`x_4p-&y?%!c_v*aj)$|I#G3e1WujBkwTNfN9jiY2VsYs@-
^F|swSM4{3-Sld_TZs-^S4&WJoi}poV&cvkYbu3hO{F07<xS6`ov*acSMt(GU7K?YllfBJIwZV<AN-
^qe2I54o4yVUA1!??Wci0drZ`u7qg&{eX*3cr2%1}kaSlH(lbFr8I@?4ts~|YL3WAf#Fg4}j9Y_l@lSXECW-
5~HRl9b}^r|I%iPu*fW@?w|2`1CP_8Y9!FvdE9*os|m=Wo5<Oif+d??Vxmp%8$DY-
%cM&{aixU8ln~&Q33)g$yP`lwyW!FXI>b(jF_IuWiFcBCRW+tSg{MZD!$&qaVRear>=V>S3CAEKOV&DajZX%N?uXBQaS%5_xk;=A
1}6OkLA5sOp=E=wC3!7e*e}VTpZM4EO3b`*vE|AfGg_LbY{y+dsGTPa5c~W&B;&65GSl$HZapEIcG7T7G;iz*_qhWcM^H>}38u=8
~nA-
X+Jf3d<el9c&W8&K;V;V6#&*4IQ(i5$&$Aj7I5&%($1%N$a|6RJ&^wTbJFTVqHeQug`3ZQeD!)$P<nIsg)sSQq>An3&XA}!>+=xj
n6W6PjkBueBs!^Zo5`0?Z#Pm*rn+XvosCMmZ+c6#6HcVi89e=aIo1^mT<s}09~yB9h@DQU}dbd$XH2+#iFY-
?|j+FvK<yHA@qQ*g%t<Gi-UQ`TIlb{Y0+P%u9jeMl}!^z^a(Bd3z_}JO6$E)jJ8mWX5P#Mq&%IacB|Ee&Hx@WYZvjw%vu*+)JRs-
yYa@<h4*K}`^_4N;z6GK%(|<kD8;P&vFJ)+)s=$iO2LRod7N-
tbPF=Ng}LA%M59}r{!c3#7bz6%VARV#6L$Md7Xho?XWYV*SGhHc+?p1#EY0ijEH1+$CEM-EuD7L!q4&^o^X{OF$143FR{D2(3S6)
~ON%%nQ*f%_rY^s1QF+~>vaA9-is2I{A=+B)mJ=66C3Z!{OhMP#n)$|V_0DYd&eW9Viw~@#SIyGVYusZ3+S|a-v_JgYZ~ymS-
u>tIfBNw+-~aCS-
@h9#jDPpT|7txr7g2jz?YsZ<5AVj+8!%%gyi4>W#a)Z;#0ibFJW6T;>Xj89GD~}Vw;B=RcAA$Kdr4Eybq_(hy)Iib+Jn>LjYgg;{
!EIn4xjDZoNhSZ7_HlonYKQpK%AtzR3%%zIn3t?<jpV#)%)m}q`oo6!SLJO*{nyClfvBzKGl>>&GGgGA7wYeI3s+EK)WtrN8sZKW
tYr(N|?3;%58{mM?g;}SY&%wvtF}|JY0KmZ=}w>chk<OCNv`Yv%Q}9lc4J!K{u*p5k2EH#+&1E-
e9sBm#9`lOgt{}1~)n5d8YOBQFDvlmY6i%#<AbER?V2JOj4g6_Kuee0%LDgbDsITR+Ic~5CpdaK??VmOWhKPcbAJl_AN+y>}8}>q
?ae=(#gybbL2#KD=&|xUSHi66HiJ$?jqG6n@P#;6HrNyQJEEYb%hsb4jNaS6ty#enRQP0nb?+%W<3Lk5H0tylD0(YE&)e-
0%oU<XjRdxinygk-+9gODPD6VDH?8%(!)tAQFBpd%_ZI5eRudNS?kZzRDI(P&wC*a4_-K>-
sZ8peV_EcpSWhaiRNYwd@x4j?=rcx<NTyCFR~bE&_|wP`UKE#g+t2sxoOxE&^(HmnULPkWqFduaptsYaLm1|PK$O7u6loqZo0xl>
9XDi|HFB$Y7)XB&C^1wNTc<(L=<=Hq22{`<Yj7$pYOiZ>jVRPzWGwWiqUhLz7HU9l13Q}VC`L$w*`Z=YfaV+JTplJ8(*aA+gn?FF
g^J&D8p*bI!GsGuFAa1oja)yZsY7zdx4|Ir=;n#@sgy)G%pq07pWh?HM^o!5~=I1jCQ_ZY%>*F?~5|*=88EU3$Nv5$HS;qL72SSI
|Ws?C`I+=aBz|uA1{;QH72BQTG4Y}%4$|pq}qCSY}2Em)!Lq{53TG40f15Vn7QSkUr@z;4tmWTLhkmO3A>5XH~mH@HETS`SZLKLv
Wl9u>Xc;;wC3aCfo|_^({sRGiBYp|DXZtNFz1LyT$QqVD@c-$?prT*!gkhLMdCiE;}f<6|4`V>`h=d#LfhZPR@ln+S-
&_u1|ArFABdME%`>9ZeS0r%hemdFm-
~tdGirZW0(!LxtJK<p6JC&wTE}bUh6>O*9x>w0D~H>wvoy?jo6xd911cMUO4VAQN|L4*kT9LB-
}Elo^!r?S8nndi*uIsu#2tCt&syS+ti@$5a=U}4x@ddZA^Efz!5u3G5t61~l`JdX$iR-
%$jk??ZZd)t(<7}Bhzy`bO<@d1(mZ(VNHYPFeEGg|vlAY(79L}ez8H?rNqSe0j0__?vci+K?3ks?RU=5?tA#ix%&VsRwx#XDuUQ+
ccz~+j(K17+YQ%BAqUAM@fPnVa6FoMb)6D#3PSXsBIb<<HoD@xZP9>Xe@*(+jlS$G@JE1tK-sV-T@GZkt+;Mw<+$c!Jx%<-
<w)N|w<bAwodCxKXD_Y+3l{>EmJ{KiTUqQ^vvfL5Y*eK$kSQd*G+8i^GqJ_4An2Gkb3C*||9a?IOLDKY+kR;tpsX;IJgK_HbyD~N
w!lDH{-y5w3m?YKc%Sr?13!gCITfk{qE>xayEz3EnTnlrBjnPF*V+a*#7ximgNSf}8ER=BHJh71ji@E7ppceI<a-)qX$9;?U-
3oapO_X?lveT~R<-
Vn9J7Ljy1$czDH0XI}D%!>zSc@%Mv`doBxUzVRw6IosJ}peJhF7$4*70Ujv~f1FiKb}zN!WO*w?~mSqnM3(iaYlS#@6(VuVjDQX1
8O(S~iQU78GNcWre9|>C6cSHMUkMYM2AhPrmJu2yWNH+lu1((uW-
c%W>cQOIre(CCg^7WyByGyOt3P+doUWFOh`0ty~YXu+d_4NS+KWQOb`02}ac&YPCGd5_F+Y@eqW^pr!kujk}iVf#z{G(yo`ZPq3@
*%=YEJXdHap641**WH`FN9JYP0_jU2@axgNt2qIeM4uYO)%qBddMh+KwtKN2`)kkosMr+~)R`YEe*$%wb-1N^BZ(H3`*-
_NTY0*YHZu{HZW-7@j2W)B~qZ~v|x*eIYYd0N66k>{onID{{`HbTvW6C2=(^^E4VbJzS-UvwBYaM$9NZV@zD?a4za)NklBrCFa;q
rJHOKy>B^c5V^8r3_NB<Z$YHn`nL8@p`cinWN(##Qp}HV!wTMC5NfrTn(Iam4b78O4G36Ed2EjE}!<4-
XHPI{8lsgxYP!q*aYR##)|a*^#tu*s-UIv~id_6h6UFxNVKrJz}pW-
d?X8d56r)0)%3|?MT{9xz=*n8AnFRDKZ!azKjB`xkNVFkhVex<^WomagJv|Ycn1vpW20>dZxH3#xTu0H)+FkNJ7szo1|W?T|}X$4
d>iq6TlKA&Df2ZoYpSF!A;iM1+jKP>As(QH^a&J$)y?{AIBUy89%wytmlX|Niy1nBpEj$C+Y2+wM#OF*&_LjX_kl72>)ziA}#!fE
cx_?aR@zQDdQyF33k#@xot^G8>0jnGcF5SWX!ll()4V~nBEuB+l3n&CSc+oqV&gj)H%u6<$0otvCDHC$!wiGvc?W9?bdc+cE}Qi`
}UP>SF{-
IWxZ4SBu~vFPbiVmzj;iI?O0ZvwjB!_(zatS0!uZ+#6zOx*cc_BS=5|#KX@$elrmDbXSumU2pcCUcc&UBDG%wLzycZ4#D~2fjA=D
?b{^B)VF!7`oT|2BS9XKe!`#jlInBrimD9A8CE1K~AaR;*v?Lk6#zozIy?q-fT8+F}n5O1}%o(dO7;_+2H3nlAhpROhbGx-
%8H3O>OJC~MHYN7$R4p1h7Kf{`{>nIb!^fDOaoPu=XN=sO^a-qOC*M@<;pct08vC!4X5V)ZN58Gd1jupY!+j5NcoL3YO-
z8yQ7}<;Jf`73^UOQ0P_@yy3fAw4Zqs}4xDPiNMrc=d_8VFrQ!-M8G*YiVHqzE;(8)6r-F-OiY!6k-iL%n-
Cj|1AElnM(!eKx)euC9)i^phu1&j|ZYzCGDtClPyOHfrymMnHuW47j~>Y9w7iYG$H7(`jaCdfdTua+Pyy9=uk7Z0JQeK4G4y#7qB
NsHgV{qB!H{_d}T`2LIk2LYvNqW
"""


def get_netlist():
    return zlib.decompress(base64.b85decode("".join(NETLIST_B85.split()))).decode()


# ---------------------------------------------------------------------------
# iCE40 bitstream -> BRAM initialisation words
# ---------------------------------------------------------------------------
def update_crc16(crc, byte):
    for i in range(7, -1, -1):
        xor = 0x1021 if ((crc >> 15) ^ ((byte >> i) & 1)) else 0
        crc = ((crc << 1) ^ xor) & 0xffff
    return crc


def extract_bram_words(bitstream_path):
    data = open(bitstream_path, "rb").read()

    crc = 0xffff
    pos = 0
    preamble = 0
    while True:
        if pos >= len(data):
            raise ValueError("iCE40 preamble not found")
        b = data[pos]
        pos += 1
        crc = update_crc16(crc, b)
        preamble = ((preamble << 8) | b) & 0xffffffff
        if preamble == 0x7eaa997e:
            break

    bank = width = height = offset = 0
    bram = {}          # (bank, x, y) -> 1
    crc_ok = False
    wakeup = False

    while not wakeup:
        cmd = data[pos]
        pos += 1
        crc = update_crc16(crc, cmd)
        n = cmd & 0x0f
        payload = 0
        for _ in range(n):
            b = data[pos]
            pos += 1
            crc = update_crc16(crc, b)
            payload = (payload << 8) | b

        cls = cmd & 0xf0
        if cls == 0x00:
            if payload in (0x01, 0x03):          # CRAM / BRAM data
                nbits = width * height
                store = payload == 0x03
                for i in range(nbits // 8):
                    b = data[pos]
                    pos += 1
                    crc = update_crc16(crc, b)
                    if store:
                        for j in range(8):
                            if (b << j) & 0x80:
                                x = (i * 8 + j) % width
                                y = (i * 8 + j) // width + offset
                                bram[(bank, x, y)] = 1
                # two-byte zero end token, included in CRC
                for _ in range(2):
                    b = data[pos]
                    pos += 1
                    crc = update_crc16(crc, b)
            elif payload == 0x05:                # reset CRC
                crc = 0xffff
            elif payload == 0x06:                # wakeup
                wakeup = True
            else:
                raise ValueError("unknown command 0x%02x/0x%02x" % (cmd, payload))
        elif cls == 0x10:
            bank = payload
        elif cls == 0x20:
            crc_ok = crc == 0
        elif cls in (0x50, 0x90):
            pass
        elif cls == 0x60:
            width = payload + 1
        elif cls == 0x70:
            height = payload
        elif cls == 0x80:
            offset = payload
        else:
            raise ValueError("unknown command 0x%02x/0x%02x" % (cmd, payload))

    if not crc_ok:
        raise ValueError("bitstream CRC-16-CCITT check failed")

    # --- locate the inferred RAM tile (name ram40_<x>_<y> in the netlist) ---
    m = re.search(r"\bram40_(\d+)_(\d+)\b", get_netlist())
    if not m:
        raise ValueError("no SB_RAM40_4K instance found in netlist")
    tile_x, tile_y = int(m.group(1)), int(m.group(2))

    # iCE40 1k geometry used by IceStorm's BramIndexConverter
    chip_w, chip_h = 12, 16
    right_half = tile_x > chip_w // 2
    top_half = tile_y > chip_h // 2
    bank_num = (1 if top_half else 0) | (2 if right_half else 0)
    y_offset = tile_y - 1
    if top_half:
        y_offset = tile_y - chip_h // 2
    bank_off = 16 * (y_offset // 2)

    # Rebuild the 16 x 256 bit INIT rows for this RAM tile.
    rows = []
    for bit_y in range(16):
        row = 0
        for bit_x in range(255, -1, -1):
            index = 256 * bit_y + (16 * (bit_x // 16) + 15 - bit_x % 16)
            bx = bank_off + index % 16
            by = index // 16
            row = (row << 1) | (1 if bram.get((bank_num, bx, by)) else 0)
        rows.append(row)

    # SB_RAM40_4K model: memory[bit_y*16 + i] = INIT_bit_y[16*i +: 16]
    mem = [0] * 256
    for bit_y in range(16):
        for i in range(16):
            mem[bit_y * 16 + i] = (rows[bit_y] >> (16 * i)) & 0xffff
    return mem


# ---------------------------------------------------------------------------
# Tiny Verilog-expression evaluator (only the subset emitted by icebox_vlog)
# ---------------------------------------------------------------------------
TOK_RE = re.compile(r"\s*(?:(\d+)'b([01]+)|([A-Za-z_][A-Za-z0-9_]*)|(\d+)|(.))")


def tokenize(expr):
    out = []
    for m in TOK_RE.finditer(expr):
        if m.group(1) is not None:
            out.append(("num", int(m.group(2))))
        elif m.group(3):
            out.append(("id", m.group(3)))
        elif m.group(4):
            out.append(("num", int(m.group(4))))
        elif m.group(5):
            out.append(("op", m.group(5)))
    return out


def parse_expr(toks):
    def parse_tern(i):
        a, i = parse_or(i)
        if i < len(toks) and toks[i] == ("op", "?"):
            b, i2 = parse_tern(i + 1)
            if toks[i2] != ("op", ":"):
                raise ValueError("bad ternary")
            c, i3 = parse_tern(i2 + 1)
            return "(%s if %s else %s)" % (b, a, c), i3
        return a, i

    def parse_or(i):
        a, i = parse_and(i)
        while i < len(toks) and toks[i] == ("op", "|"):
            b, i = parse_and(i + 1)
            a = "(%s or %s)" % (a, b)
        return a, i

    def parse_and(i):
        a, i = parse_unary(i)
        while i < len(toks) and toks[i] == ("op", "&"):
            b, i = parse_unary(i + 1)
            a = "(%s and %s)" % (a, b)
        return a, i

    def parse_unary(i):
        t = toks[i]
        if t == ("op", "!"):
            a, i = parse_unary(i + 1)
            return "(not %s)" % a, i
        if t == ("op", "("):
            a, i = parse_tern(i + 1)
            if toks[i] != ("op", ")"):
                raise ValueError("bad paren")
            return a, i + 1
        if t[0] == "num":
            return str(t[1]), i + 1
        if t[0] == "id":
            return "v.get(%r,0)" % t[1], i + 1
        raise ValueError("bad token %r" % (t,))

    s, i = parse_tern(0)
    if i != len(toks):
        raise ValueError("trailing tokens")
    return s


def compile_expr(expr):
    return compile(parse_expr(tokenize(expr.strip())), "<net>", "eval")


# ---------------------------------------------------------------------------
# Netlist simulator
# ---------------------------------------------------------------------------
class Sim(object):
    def __init__(self, netlist, mem):
        self.mem = mem

        hdr = re.search(r"module chip \((.*?)\);", netlist, re.S).group(1)
        self.IN = []
        for tok in hdr.split(","):
            tok = tok.strip().split()
            if tok and tok[0] == "input":
                self.IN.append(tok[1])

        self.assigns = []
        for m in re.finditer(r"^\s*assign\s+([A-Za-z0-9_]+)\s*=\s*(.*?);\s*$",
                             netlist, re.M):
            self.assigns.append((m.group(1), compile_expr(m.group(2))))

        self.ffs = []
        for m in re.finditer(
                r"always\s*@\(posedge\s+\w+\)\s*if\s*\((.*?)\)\s*"
                r"([A-Za-z0-9_]+)\s*<=\s*(.*?);", netlist):
            en, reg, rhs = m.groups()
            q = re.match(r"(.*?)\?\s*(.*?)\s*:\s*(.*)$", rhs)
            if not q:
                raise ValueError("cannot parse FF RHS: %r" % rhs)
            cond, tv, fv = q.groups()
            self.ffs.append((
                compile_expr(en),
                reg,
                compile_expr(cond),
                compile_expr(tv),
                compile_expr(fv),
            ))

        ram = re.search(r"SB_RAM40_4K #\((.*?)\)\s*ram40_\d+_\d+\s*\((.*?)\);",
                        netlist, re.S)
        if not ram:
            raise ValueError("RAM instance not found")
        ports = ram.group(2)
        pmap = {}
        for m in re.finditer(r"\.(\w+)\((.*?)\)\s*(?=,\s*\.|\Z)", ports, re.S):
            s = m.group(2).strip()
            if s.startswith("{") and s.endswith("}"):
                s = [x.strip() for x in s[1:-1].split(",")]
            else:
                s = [s]
            pmap[m.group(1)] = s
        self.RADDR = [compile_expr(x) for x in pmap["RADDR"]]
        self.RDATA = pmap["RDATA"]
        self.RE = compile_expr(pmap["RE"][0])
        self.RCLKE = compile_expr(pmap["RCLKE"][0])

        self.v = {}
        for p in self.IN:
            self.v[p] = 0
        for _, reg, _, _, _ in self.ffs:
            self.v[reg] = 0
        self.v["__rdata_i"] = 0
        self.v["__r8"] = 0
        for net in self.RDATA:
            if net.startswith("open"):
                self.v[net] = 0
        self._globals = {"v": self.v}

    def ev(self, code):
        return 1 if eval(code, self._globals) else 0

    def settle(self):
        for _ in range(300):
            changed = False
            for lhs, expr in self.assigns:
                x = self.ev(expr)
                if self.v.get(lhs) != x:
                    self.v[lhs] = x
                    changed = True

            # SB_RAM40_4K READ_MODE=1 output network
            rd = self.v["__rdata_i"]
            mask = 0xAAAA if self.v["__r8"] == 0 else 0x5555
            ri = rd & (~mask & 0xffff)
            rdat = [0] * 16
            for k in range(8):
                # In this design the display taps RDATA[2k] (NOT 2k+1).
                rdat[2 * k] = 1 if ((ri >> (2 * k)) & 3) else 0
            for idx, net in enumerate(self.RDATA):
                bit = 15 - idx
                if net.startswith("open"):
                    continue
                x = rdat[bit]
                if self.v.get(net) != x:
                    self.v[net] = x
                    changed = True
            if not changed:
                return
        raise RuntimeError("combinational logic did not settle")

    def tick(self):
        self.settle()

        new_ff = []
        for en, reg, cond, tv, fv in self.ffs:
            if self.ev(en):
                new_ff.append((reg, self.ev(tv) if self.ev(cond) else self.ev(fv)))

        if self.ev(self.RE) and self.ev(self.RCLKE):
            addr = 0
            for i, net in enumerate(self.RADDR):
                addr |= self.ev(net) << (10 - i)
            self.v["__rdata_i"] = self.mem[addr & 0xff]
            self.v["__r8"] = (addr >> 8) & 1

        for reg, x in new_ff:
            self.v[reg] = x
        self.settle()


# ---------------------------------------------------------------------------
# Unlock sequence (input pins recovered by solving the unlock cone)
# ---------------------------------------------------------------------------
KEY_ONES = set("""
io_0_5_1 io_0_6_0 io_0_6_1 io_10_0_0
io_13_4_0 io_13_6_1 io_13_8_0 io_13_8_1
io_5_0_0 io_6_17_1 io_7_17_1 io_9_0_0 io_9_0_1
""".split())

# Display pins, bit 0 .. bit 7
DATA = """io_5_17_0 io_3_0_0 io_4_0_0 io_0_3_0
          io_4_0_1 io_2_0_0 io_0_2_0 io_0_2_1""".split()


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    bitstream = os.path.join(here, "files", "lockpick.bin")

    mem = extract_bram_words(bitstream)
    sim = Sim(get_netlist(), mem)

    for p in sim.IN:
        sim.v[p] = 1 if p in KEY_ONES else 0
    sim.v["io_0_8_0"] = 1      # reset
    sim.v["io_5_17_1"] = 0
    sim.tick()

    sim.v["io_0_8_0"] = 0      # release reset, pulse enter
    sim.v["io_5_17_1"] = 1
    sim.tick()

    out = []
    for cycle in range(59):
        sim.v["io_5_17_1"] = 0
        sim.tick()
        if cycle % 2 == 1:
            out.append(sum(sim.v[p] << bit for bit, p in enumerate(DATA)))

    print(bytes(out).decode("ascii"))


if __name__ == "__main__":
    main()
