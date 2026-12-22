import { useState } from 'react';
export const B = () => <i>{useState<number>(0)[0]}</i>;
