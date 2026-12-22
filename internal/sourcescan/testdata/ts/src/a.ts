import type { Request } from 'express';
import { parse } from 'qs';
export const f = (r: Request) => parse(r.url);
