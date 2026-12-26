import Link from "next/link";
import type { ComponentProps } from "react";
/** Link sem pré-carregamento: com dezenas de links por página, o Next pediria tudo de uma vez e esbarraria no limite de pedidos do servidor. */
export default function Elo(p: ComponentProps<typeof Link>) { return <Link prefetch={false} {...p} />; }
